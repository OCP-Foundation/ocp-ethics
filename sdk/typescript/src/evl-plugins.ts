/**
 * Pluggable EVL — custom enterprise ethics checks.
 * Port of sdk/python/ocp/ethics/evl_plugins.py.
 *
 * Plugins run after the pipeline step named by `after`. They receive deep
 * copies of the message and context (they cannot mutate them). A plugin that
 * throws, times out or returns a non-result is a failure: if the plugin is
 * `required` the pipeline fails closed; otherwise the failure is downgraded to
 * a warning. A plugin that explicitly returns `passed: false` always blocks.
 */
import { Obj, deepCopy, isObj } from './util';

export const DEFAULT_TIMEOUT_SECONDS = 5.0;

export interface EVLPluginResult {
  passed: boolean;
  reason?: string | null;
  code?: string | null;
  remediation?: string | null;
  isWarning?: boolean;
  /** Filled in by the registry. */
  plugin?: string;
  /** True when the plugin crashed/timed out (not a verdict). */
  errored?: boolean;
  /** Copied from the plugin definition. */
  required?: boolean;
}

export interface EVLPlugin {
  name: string;
  handler: (msg: any, ctx: any) => EVLPluginResult | Promise<EVLPluginResult>;
  /** Pipeline step after which the plugin runs (default: bias_check). */
  after?: string;
  required?: boolean;
  description?: string;
  /** Seconds (default: registry default 5s). */
  timeout?: number;
}

const TIMEOUT = Symbol('timeout');

function withTimeout<T>(p: Promise<T>, seconds: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(TIMEOUT), seconds * 1000);
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

export class EVLPluginRegistry {
  private plugins = new Map<string, EVLPlugin>();
  constructor(public defaultTimeout: number = DEFAULT_TIMEOUT_SECONDS) {}

  /** Register a plugin; refuses to overwrite an existing name unless `overwrite`. */
  register(p: EVLPlugin, overwrite = false): void {
    if (!p || typeof p.name !== 'string' || !p.name || typeof p.handler !== 'function') {
      throw new Error('invalid plugin');
    }
    if (this.plugins.has(p.name) && !overwrite) throw new Error(`plugin '${p.name}' already registered`);
    this.plugins.set(p.name, { ...p, after: p.after ?? 'bias_check', required: p.required ?? false });
  }

  unregister(name: string): void {
    this.plugins.delete(name);
  }

  pluginsAfter(step: string): EVLPlugin[] {
    return [...this.plugins.values()].filter((p) => p.after === step);
  }

  /** Plugins whose `after` is not one of `knownSteps` (run at the end of the pipeline). */
  pluginsNotAfter(knownSteps: readonly string[]): EVLPlugin[] {
    return [...this.plugins.values()].filter((p) => !knownSteps.includes(p.after as string));
  }

  /**
   * Run plugins (all, those with `after === step`, or an explicit list).
   * Stops at the first blocking result. Each plugin gets deep copies.
   */
  async runPlugins(message: unknown, context: Obj = {}, after?: string | null,
                   only?: EVLPlugin[]): Promise<EVLPluginResult[]> {
    const results: EVLPluginResult[] = [];
    const list = only ?? [...this.plugins.values()];
    for (const p of list) {
      if (after !== undefined && after !== null && p.after !== after) continue;
      const timeout = p.timeout ? p.timeout : this.defaultTimeout;
      let r: EVLPluginResult;
      try {
        const out = p.handler(deepCopy(message), deepCopy(context ?? {}));
        const res = await withTimeout(Promise.resolve(out), timeout);
        if (!isObj(res) || typeof res.passed !== 'boolean') throw new TypeError('plugin returned a non-result');
        r = { ...res, plugin: p.name, required: Boolean(p.required) };
      } catch (e) {
        const reason = e === TIMEOUT ? 'timed out' : (e instanceof Error ? e.name : 'error');
        r = {
          passed: false, reason: `Plugin ${p.name}: ${reason}`,
          plugin: p.name, errored: true, required: Boolean(p.required),
        };
      }
      results.push(r);
      if (!r.passed && !r.isWarning && (r.required || !r.errored)) break;
    }
    return results;
  }

  get pluginCount(): number { return this.plugins.size; }

  listPlugins(): Array<{ name: string; after: string | undefined; required: boolean }> {
    return [...this.plugins.values()].map((p) => ({ name: p.name, after: p.after, required: Boolean(p.required) }));
  }
}
