"""OpenTelemetry Observability — EVL/EAL spans and metrics. Enhancement #8.

Memory is bounded: spans live in a fixed-size ring, latency statistics are
running aggregates, and metric names are drawn from a closed set.
"""
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

@dataclass
class Span:
    name:str; start_time:float=0; end_time:float=0; attributes:dict=field(default_factory=dict); status:str="OK"
    def __post_init__(self):
        if not self.start_time: self.start_time=time.time()
    def finish(self,status="OK"): self.end_time=time.time(); self.status=status
    @property
    def duration_ms(self): return ((self.end_time or time.time())-self.start_time)*1000

class EthicsObservability:
    MAX_SPANS = 10000
    MAX_SPAN_NAMES = 200
    _STATUSES = frozenset({"pass", "reject", "error"})

    def __init__(self):
        self._spans=deque(maxlen=self.MAX_SPANS); self._metrics=defaultdict(int)
        self._lat_sum=defaultdict(float); self._lat_count=defaultdict(int)
    class _Ctx:
        def __init__(s,obs,span): s.obs=obs; s.span=span
        def __enter__(s): return s.span
        def __exit__(s,exc_type,exc,tb):
            s.span.finish("ERROR" if exc_type else "OK"); s.obs._spans.append(s.span)
            name=s.span.name
            if name in s.obs._lat_count or len(s.obs._lat_count) < s.obs.MAX_SPAN_NAMES:
                s.obs._lat_sum[name]+=s.span.duration_ms; s.obs._lat_count[name]+=1
            return False   # never swallow exceptions
    def trace_evl(self,msg_id): return self._Ctx(self, Span("ocp.evl.validate",attributes={"message_id":msg_id}))
    def trace_evl_step(self,step,msg_id): return self._Ctx(self, Span(f"ocp.evl.{step}",attributes={"message_id":msg_id}))
    def record_evl_result(self,status,code=None):
        key=status.lower() if isinstance(status,str) and status.lower() in self._STATUSES else "other"
        self._metrics[f"evl.{key}"]+=1
    def get_metrics(self):
        r=dict(self._metrics)
        for n,c in self._lat_count.items():
            if c: r[f"{n}.avg_ms"]=self._lat_sum[n]/c; r[f"{n}.count"]=c
        return r
