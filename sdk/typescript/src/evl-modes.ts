/**
 * EVL Mode Presets — minimal / standard / full / custom.
 * Port of sdk/python/ocp/ethics/evl_modes.py.
 *
 * Steps 1 (prohibited_use_scan) and 2 (consent_verification) are always
 * enabled. Any unknown risk tier resolves to `full` (never `minimal`);
 * unknown mode names throw.
 */
import { RiskTier, normalizeTag } from './constants';

export const ALL_STEPS = [
  'prohibited_use_scan', 'consent_verification', 'autonomy_gate',
  'bias_check', 'synthetic_content_check', 'cascade_check',
] as const;
export type StepName = typeof ALL_STEPS[number];
export const ALWAYS_ON: readonly string[] = ['prohibited_use_scan', 'consent_verification'];

export class EVLMode {
  constructor(public name: string, public steps: Record<string, boolean> = {}) {}

  static minimal(): EVLMode {
    return new EVLMode('minimal', {
      prohibited_use_scan: true, consent_verification: true, autonomy_gate: false,
      bias_check: false, synthetic_content_check: false, cascade_check: false,
    });
  }

  static standard(): EVLMode {
    return new EVLMode('standard', {
      prohibited_use_scan: true, consent_verification: true, autonomy_gate: true,
      bias_check: true, synthetic_content_check: false, cascade_check: false,
    });
  }

  static full(): EVLMode {
    return new EVLMode('full', Object.fromEntries(ALL_STEPS.map((s) => [s, true])));
  }

  /** Resolve a mode (instance passes through) or name. Throws for unknown names. */
  static fromName(name: unknown): EVLMode {
    if (name instanceof EVLMode) return name;
    const key = normalizeTag(name);
    switch (key) {
      case 'minimal': return EVLMode.minimal();
      case 'standard': return EVLMode.standard();
      case 'full': return EVLMode.full();
      default:
        throw new Error(`unknown EVL mode ${JSON.stringify(name)}; expected one of minimal, standard, full`);
    }
  }

  /** HIGH/UNACCEPTABLE -> full, LIMITED -> standard, MINIMAL -> minimal; anything else (unknown tier, non-string) -> full. */
  static fromRiskTier(tier: unknown): EVLMode {
    const t = typeof tier === 'string' ? normalizeTag(tier) : tier;
    switch (t) {
      case RiskTier.HIGH:
      case RiskTier.UNACCEPTABLE: return EVLMode.full();
      case RiskTier.LIMITED: return EVLMode.standard();
      case RiskTier.MINIMAL: return EVLMode.minimal();
      default: return EVLMode.full();
    }
  }

  static custom(steps: Partial<Record<StepName, boolean>>): EVLMode {
    const unknown = Object.keys(steps).filter((s) => !(ALL_STEPS as readonly string[]).includes(s));
    if (unknown.length) throw new Error(`unknown EVL steps: ${unknown.sort().join(', ')}`);
    const merged: Record<string, boolean> = { ...steps };
    for (const s of ALWAYS_ON) merged[s] = true;
    return new EVLMode('custom', Object.fromEntries(ALL_STEPS.map((s) => [s, Boolean(merged[s])])));
  }

  isStepEnabled(step: string): boolean {
    if (ALWAYS_ON.includes(step)) return true;
    return Object.hasOwn(this.steps, step) && this.steps[step] === true;
  }

  /** Alias of isStepEnabled (kept for backwards compatibility). */
  isEnabled(step: string): boolean {
    return this.isStepEnabled(step);
  }

  /** Union of enabled steps (used to escalate, never relax). */
  mergedWith(other: EVLMode): EVLMode {
    return new EVLMode(`${this.name}+${other.name}`,
      Object.fromEntries(ALL_STEPS.map((s) => [s, this.isStepEnabled(s) || other.isStepEnabled(s)])));
  }
}
