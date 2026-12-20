"""Knowledge Marketplace — Publish/discover/trade knowledge. Enhancement #16.

Publishers cannot self-assert integrity fields: listing_id, created_at,
downloads and evl_validated are set by the marketplace (evl_validated starts
False and is only flipped through `mark_evl_validated`).
"""
import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

@dataclass
class KnowledgeListing:
    listing_id:str=""; publisher:str=""; domain:str=""; title:str=""
    knowledge_type:str="insight"; risk_tier:str="minimal"; quality_score:float=0
    price_tokens:float=0; generation_count:int=0; created_at:str=""; downloads:int=0; evl_validated:bool=False
    rating_count:int=0
    _raters:set=field(default_factory=set, repr=False)
    def __post_init__(self):
        if not self.listing_id: self.listing_id=f"kl-{uuid.uuid4()}"
        if not self.created_at: self.created_at=datetime.now(timezone.utc).isoformat()

def _num(name, v, lo=0.0, hi=None):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < lo or (hi is not None and v > hi):
        raise ValueError(f"{name} out of range")
    return v

class KnowledgeMarketplace:
    MAX_LISTINGS = 100000

    def __init__(self): self._listings={}
    def publish(self, publisher, domain, title, knowledge_type="insight", risk_tier="minimal",
                quality_score=0.0, price_tokens=0.0, generation_count=0):
        if not all(isinstance(x, str) and x.strip() for x in (publisher, domain, title)):
            raise ValueError("publisher, domain and title must be non-empty strings")
        if len(self._listings) >= self.MAX_LISTINGS:
            raise ValueError("marketplace is full")
        _num("quality_score", quality_score, 0.0, 1.0)
        _num("price_tokens", price_tokens)
        if isinstance(generation_count, bool) or not isinstance(generation_count, int) or generation_count < 0:
            raise ValueError("generation_count out of range")
        l=KnowledgeListing(publisher=publisher,domain=domain,title=title,knowledge_type=knowledge_type,
                           risk_tier=risk_tier,quality_score=quality_score,price_tokens=price_tokens,
                           generation_count=generation_count)
        self._listings[l.listing_id]=l; return l
    def mark_evl_validated(self, lid, validated_by):
        """Record that an independent EVL check passed (caller must be the marketplace operator)."""
        if not validated_by: raise ValueError("validated_by required")
        l=self._listings.get(lid)
        if l is None: return False
        l.evl_validated=True; return True
    def search(self, domain=None, min_quality=0, max_gen=10, limit=20, require_evl_validated=False):
        limit = max(0, min(int(limit), 1000))
        results=[l for l in self._listings.values()
                 if (not domain or l.domain.startswith(domain)) and l.quality_score>=min_quality
                 and l.generation_count<=max_gen and (l.evl_validated or not require_evl_validated)]
        return sorted(results,key=lambda x:x.quality_score,reverse=True)[:limit]
    def rate(self, lid, score, rater=None):
        """Add a rating in [0,1]. If `rater` is given, each rater counts once per listing."""
        _num("score", score, 0.0, 1.0)
        l=self._listings.get(lid)
        if not l: return False
        if rater is not None:
            if rater in l._raters or rater == l.publisher: return False
            l._raters.add(rater)
        l.quality_score=(l.quality_score*l.rating_count+score)/(l.rating_count+1); l.rating_count+=1
        return True
    def record_download(self, lid):
        l=self._listings.get(lid)
        if l: l.downloads+=1
