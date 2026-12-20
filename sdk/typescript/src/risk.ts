/**
 * Risk Classification — 4-tier system. Port of sdk/python/ocp/ethics/risk_classification.py.
 */
import { RiskTier, UNACCEPTABLE_CAPABILITIES, normalizeTag } from './constants';
import { fnmatchcase } from './util';

export { RiskTier };

/** (domain, capability) -> tier; key is `${domain}\u0000${capability}`. */
const RISK_MATRIX: Record<string, RiskTier> = {
  'healthcare|cap:vision:imaging': RiskTier.HIGH,
  'healthcare|cap:nlp:report_gen': RiskTier.HIGH,
  'healthcare|*': RiskTier.HIGH,
  'finance.credit|cap:finance:risk_analysis': RiskTier.HIGH,
  'finance.trading|cap:finance:portfolio_optimization': RiskTier.HIGH,
  'legal.litigation|cap:nlp:classification': RiskTier.HIGH,
  'legal.compliance|cap:nlp:classification': RiskTier.LIMITED,
  'education.assessment|cap:nlp:classification': RiskTier.HIGH,
  'education.tutoring|cap:nlp:summarization': RiskTier.LIMITED,
  'research.data_analysis|cap:data:clustering': RiskTier.LIMITED,
  'engineering.software|cap:code:generation': RiskTier.LIMITED,
};

/** Tier ranks (Map: tier names come from untrusted input, so no prototype lookups). */
export const TIER_RANK: ReadonlyMap<string, number> = new Map([
  ['minimal', 0], ['limited', 1], ['high', 2], ['unacceptable', 3],
]);

export class RiskClassifier {
  private matrix = new Map<string, RiskTier>();

  /** `customMatrix` keys are `"<domain>|<capability>"`. */
  constructor(customMatrix: Record<string, RiskTier> = {}) {
    for (const [k, v] of Object.entries({ ...RISK_MATRIX, ...customMatrix })) this.matrix.set(k, v);
  }

  /** Highest applicable tier for the given domains and capabilities. */
  classify(domains: string[], capabilities: string[]): RiskTier {
    for (const raw of capabilities) {
      const cap = normalizeTag(raw);
      if (!cap) continue;
      for (const blocked of UNACCEPTABLE_CAPABILITIES) {
        if (fnmatchcase(cap, blocked)) return RiskTier.UNACCEPTABLE;
      }
    }
    let highest = RiskTier.MINIMAL;
    const bump = (t: RiskTier | undefined) => {
      if (t === undefined) return;
      // an unknown tier in a custom matrix is treated as high (fail closed)
      const eff: RiskTier = TIER_RANK.has(t) ? t : RiskTier.HIGH;
      if (TIER_RANK.get(eff)! > TIER_RANK.get(highest)!) highest = eff;
    };
    for (const domain of domains) {
      for (const cap of capabilities) {
        const exact = this.matrix.get(`${domain}|${cap}`);
        if (exact !== undefined) { bump(exact); continue; }
        const wild = this.matrix.get(`${domain}|*`);
        if (wild !== undefined) { bump(wild); continue; }
        const parts = domain.split('.');
        for (let i = 0; i < parts.length; i++) {
          bump(this.matrix.get(`${parts.slice(0, i + 1).join('.')}|${cap}`));
        }
      }
    }
    return highest;
  }
}
