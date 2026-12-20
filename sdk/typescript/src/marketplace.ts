/**
 * Knowledge Marketplace — publish / discover / trade knowledge.
 * Port of sdk/python/ocp/ethics/marketplace.py.
 *
 * Publishers cannot self-assert integrity fields: listingId, createdAt,
 * downloads and evlValidated are set by the marketplace (evlValidated starts
 * false and only flips through `markEvlValidated`).
 */
import { randomUUID } from './util';

export interface KnowledgeListing {
  listingId: string;
  publisher: string;
  domain: string;
  title: string;
  knowledgeType: string;
  riskTier: string;
  qualityScore: number;
  priceTokens: number;
  generationCount: number;
  createdAt: string;
  downloads: number;
  evlValidated: boolean;
  ratingCount: number;
}

function checkNum(name: string, v: unknown, lo = 0, hi?: number): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < lo || (hi !== undefined && v > hi)) {
    throw new Error(`${name} out of range`);
  }
  return v;
}

export class KnowledgeMarketplace {
  static readonly MAX_LISTINGS = 100000;
  private listings = new Map<string, KnowledgeListing>();
  private raters = new Map<string, Set<string>>();

  publish(publisher: string, domain: string, title: string, options: {
    knowledgeType?: string; riskTier?: string; qualityScore?: number; priceTokens?: number; generationCount?: number;
  } = {}): KnowledgeListing {
    for (const x of [publisher, domain, title]) {
      if (typeof x !== 'string' || !x.trim()) throw new Error('publisher, domain and title must be non-empty strings');
    }
    if (this.listings.size >= KnowledgeMarketplace.MAX_LISTINGS) throw new Error('marketplace is full');
    const quality = checkNum('qualityScore', options.qualityScore ?? 0, 0, 1);
    const price = checkNum('priceTokens', options.priceTokens ?? 0);
    const gen = options.generationCount ?? 0;
    if (!Number.isInteger(gen) || gen < 0) throw new Error('generationCount out of range');
    const l: KnowledgeListing = {
      listingId: `kl-${randomUUID()}`, publisher, domain, title,
      knowledgeType: options.knowledgeType ?? 'insight', riskTier: options.riskTier ?? 'minimal',
      qualityScore: quality, priceTokens: price, generationCount: gen,
      createdAt: new Date().toISOString(), downloads: 0, evlValidated: false, ratingCount: 0,
    };
    this.listings.set(l.listingId, l);
    return { ...l };
  }

  /** Record that an independent EVL check passed (caller must be the marketplace operator). */
  markEvlValidated(listingId: string, validatedBy: string): boolean {
    if (!validatedBy) throw new Error('validatedBy required');
    const l = this.listings.get(listingId);
    if (!l) return false;
    l.evlValidated = true;
    return true;
  }

  search(domain?: string, minQuality = 0, maxGen = 10, limit = 20, requireEvlValidated = false): KnowledgeListing[] {
    const lim = Math.max(0, Math.min(Math.trunc(limit), 1000));
    return [...this.listings.values()]
      .filter((l) => (!domain || l.domain.startsWith(domain)) && l.qualityScore >= minQuality
        && l.generationCount <= maxGen && (l.evlValidated || !requireEvlValidated))
      .sort((a, b) => b.qualityScore - a.qualityScore)
      .slice(0, lim)
      .map((l) => ({ ...l }));
  }

  /** Add a rating in [0,1]. With `rater`, each rater counts once per listing (publisher cannot self-rate). */
  rate(listingId: string, score: number, rater?: string): boolean {
    checkNum('score', score, 0, 1);
    const l = this.listings.get(listingId);
    if (!l) return false;
    if (rater !== undefined && rater !== null) {
      const set = this.raters.get(listingId) ?? new Set<string>();
      if (set.has(rater) || rater === l.publisher) return false;
      set.add(rater);
      this.raters.set(listingId, set);
    }
    l.qualityScore = (l.qualityScore * l.ratingCount + score) / (l.ratingCount + 1);
    l.ratingCount += 1;
    return true;
  }

  recordDownload(listingId: string): void {
    const l = this.listings.get(listingId);
    if (l) l.downloads += 1;
  }
}
