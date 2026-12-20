"""Pluggable EVL — Custom enterprise ethics checks. Enhancement #21.

Plugins run after the pipeline step named by ``after``. They receive a deep
copy of the message (they cannot mutate it). A plugin that raises, times out
or returns a non-result is a failure: if the plugin is ``required`` the
pipeline fails closed; otherwise the failure is downgraded to a warning.
A plugin that explicitly returns ``passed=False`` always blocks.

Fail-open default: ``required`` defaults to False, i.e. a crashing/timing-out
plugin only produces a warning. Security-relevant plugins MUST be registered with
``required=True`` (or the registry created with ``require_all=True``, which
forces every plugin to fail closed). Sync handlers run in a dedicated bounded
ThreadPoolExecutor owned by the registry (never the loop's default executor)
under the same timeout; a timed-out sync handler's thread cannot be killed and
may keep running in the background (its result is discarded). A per-plugin
circuit breaker short-circuits a plugin as failed for a cooldown after N
consecutive timeouts so hung handlers cannot keep consuming workers.
"""
from dataclasses import dataclass
from typing import Callable
import asyncio
import copy
import inspect
import logging
import time
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_WORKERS = 8
DEFAULT_BREAKER_THRESHOLD = 3
DEFAULT_BREAKER_COOLDOWN_SECONDS = 30.0


@dataclass
class EVLPluginResult:
    passed: bool
    reason: str = None
    code: str = None
    remediation: str = None
    is_warning: bool = False
    plugin: str = ""          # filled in by the registry
    errored: bool = False     # True when the plugin crashed/timed out (not a verdict)
    required: bool = False    # copied from the plugin definition


@dataclass
class EVLPlugin:
    name: str
    handler: Callable
    after: str = "bias_check"
    required: bool = False
    description: str = ""
    timeout: float = DEFAULT_TIMEOUT_SECONDS


def evl_plugin(name, after="bias_check", required=False, description="",
               timeout=DEFAULT_TIMEOUT_SECONDS):
    def decorator(func):
        func._evl_plugin = EVLPlugin(name=name, handler=func, after=after,
                                     required=required, description=description,
                                     timeout=timeout)
        return func
    return decorator


class EVLPluginRegistry:
    def __init__(self, default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
                 require_all: bool = False,
                 max_workers: int = DEFAULT_MAX_WORKERS,
                 breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD,
                 breaker_cooldown: float = DEFAULT_BREAKER_COOLDOWN_SECONDS):
        self._plugins = {}
        self.default_timeout = default_timeout
        self.require_all = require_all  # force fail-closed for every plugin
        self.max_workers = max(1, int(max_workers))
        self.breaker_threshold = max(1, int(breaker_threshold))
        self.breaker_cooldown = float(breaker_cooldown)
        self._executor = None
        self._timeouts = {}       # plugin name -> consecutive timeouts
        self._open_until = {}     # plugin name -> monotonic time the breaker closes

    def _get_executor(self):
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=self.max_workers,
                                                thread_name_prefix="evl-plugin")
        return self._executor

    def shutdown(self):
        """Release the executor (running handler threads are not killed)."""
        ex, self._executor = self._executor, None
        if ex is not None:
            ex.shutdown(wait=False, cancel_futures=True)

    def breaker_open(self, name) -> bool:
        until = self._open_until.get(name)
        if until is None:
            return False
        if time.monotonic() >= until:   # half-open: allow one trial call
            del self._open_until[name]
            self._timeouts[name] = self.breaker_threshold - 1
            return False
        return True

    def register(self, plugin, overwrite: bool = False):
        if callable(plugin) and hasattr(plugin, "_evl_plugin"):
            plugin = plugin._evl_plugin
        if not isinstance(plugin, EVLPlugin) or not plugin.name or not callable(plugin.handler):
            raise ValueError("invalid plugin")
        if plugin.name in self._plugins and not overwrite:
            raise ValueError(f"plugin {plugin.name!r} already registered")
        self._plugins[plugin.name] = plugin

    def unregister(self, name):
        self._plugins.pop(name, None)

    def plugins_after(self, step):
        return [p for p in self._plugins.values() if p.after == step]

    async def run_plugins(self, message, context=None, after=None, plugins=None):
        """Run plugins (all, or those with ``after == after``, or exactly the
        given ``plugins`` list of EVLPlugin objects, on THIS registry so its
        require_all/breaker/executor settings apply). Stops at the first
        blocking result. Each plugin gets deep copies of message and context."""
        results = []
        for p in list(self._plugins.values() if plugins is None else plugins):
            if after is not None and p.after != after:
                continue
            timeout = p.timeout if p.timeout else self.default_timeout
            if self.breaker_open(p.name):
                r = EVLPluginResult(passed=False, plugin=p.name, errored=True,
                                    reason=f"Plugin {p.name}: circuit open after repeated timeouts",
                                    required=p.required or self.require_all)
                results.append(r)
                if r.required:
                    break
                continue
            try:
                msg_copy, ctx_copy = copy.deepcopy(message), copy.deepcopy(context or {})
                if inspect.iscoroutinefunction(p.handler):
                    r = await asyncio.wait_for(p.handler(msg_copy, ctx_copy), timeout=timeout)
                else:
                    loop = asyncio.get_running_loop()
                    r = await asyncio.wait_for(
                        loop.run_in_executor(self._get_executor(), p.handler,
                                             msg_copy, ctx_copy),
                        timeout=timeout)
                    if inspect.isawaitable(r):  # sync callable returning an awaitable
                        r = await asyncio.wait_for(r, timeout=timeout)
                if not isinstance(r, EVLPluginResult):
                    raise TypeError("plugin returned a non-EVLPluginResult")
                r.plugin, r.required = p.name, (p.required or self.require_all)
                self._timeouts[p.name] = 0
            except asyncio.TimeoutError:
                logger.warning("EVL plugin %s timed out after %ss", p.name, timeout)
                n = self._timeouts.get(p.name, 0) + 1
                self._timeouts[p.name] = n
                if n >= self.breaker_threshold:
                    self._open_until[p.name] = time.monotonic() + self.breaker_cooldown
                r = EVLPluginResult(passed=False, reason=f"Plugin {p.name}: timed out",
                                    plugin=p.name, errored=True,
                                    required=p.required or self.require_all)
            except Exception as e:
                self._timeouts[p.name] = 0
                logger.warning("EVL plugin %s failed: %r", p.name, e)
                r = EVLPluginResult(passed=False, reason=f"Plugin {p.name}: {type(e).__name__}",
                                    plugin=p.name, errored=True,
                                    required=p.required or self.require_all)
            results.append(r)
            if not r.passed and not r.is_warning and (r.required or not r.errored):
                break
        return results

    @property
    def plugin_count(self):
        return len(self._plugins)

    def list_plugins(self):
        return [{"name": p.name, "after": p.after, "required": p.required}
                for p in self._plugins.values()]
