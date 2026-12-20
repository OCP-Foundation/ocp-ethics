/** Bias Disclosure — TypeScript implementation. */
export interface BiasDisclosure { knownBiases: string[]; mitigationApplied: string; residualRisk: string; affectedSubgroups: string[]; recommendation: string; }
export class BiasValidator { validate(disclosure: BiasDisclosure|null, riskTier: string): [boolean, string|null] { if (!disclosure && riskTier==='high') return [false,'Missing bias_disclosure']; return [true,null]; } }
