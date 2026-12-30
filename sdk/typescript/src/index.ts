/**
 * @ocp/ethics — TypeScript SDK for the OpenCognition Protocol Ethics Module.
 * Implements OCP Ethics Bible v2.1 Final Complete Edition.
 * Reference implementation: sdk/python; canonical EAL hash: specs/CANONICAL.md.
 */

export { EVL, validateMessageShape } from './evl';
export type { EVLResult, EVLCheck, EVLConfig, ApprovalVerifier } from './evl';
export {
  EAL, InMemoryEALStorage, EALIntegrityError, GENESIS_HASH, ENTRY_FIELDS,
  canonicalJson, canonicalHash, computeEntryHash, entrySigningBytes, normalizeEntry,
} from './eal';
export type { EALEntry, EALAnchor, EALStorage, EALOptions, Signer, SignatureVerifier } from './eal';
export { PUR, PATTERN_TYPES, PROTECTED_PUR_IDS, purSigningBytes } from './pur';
export type { PUREntry, PURMatch, PURVerifier, PUROptions, ProhibitedUsePattern, ConsentValidator } from './pur';
export {
  ConsentManager, tokenToWire, tokenFromWire, consentSigningBytes, consentContentHash, tokenCoversDomain,
} from './consent';
export type { ConsentToken, ConsentTokenWire, ConsentVerifier, ConsentManagerOptions } from './consent';
export { RiskClassifier, RiskTier } from './risk';
export { BiasValidator } from './bias';
export type { BiasDisclosure } from './bias';
export { SyntheticContentLabeler } from './synthetic';
export type { SyntheticLabel } from './synthetic';
export { CascadeCircuitBreaker, contentKey } from './cascade';
export type { CascadeEvent, CascadeOptions } from './cascade';
export { SanctionsScreener } from './sanctions';
export type { SanctionsResult } from './sanctions';
export { EVLMode, ALL_STEPS } from './evl-modes';
export { EVLPluginRegistry } from './evl-plugins';
export type { EVLPlugin, EVLPluginResult } from './evl-plugins';
export { AgentCardConverter } from './agent-card';
export { OAuthToDIDMapper, PKCEChallenge, OAuthConfig, IDTokenValidator } from './oauth';
export { EthicsObservability } from './observability';
export { AuthorizationManager, Role, capabilityCovers } from './authorization';
export type { CapabilityLease } from './authorization';
export { EventBus, EventType, createEvent } from './events';
export type { OCPEvent, Subscription } from './events';
export { SelectiveDisclosureEngine, defaultPolicy } from './selective-disclosure';
export type { DisclosurePolicy, PartialDisclosure } from './selective-disclosure';
export { KnowledgeMarketplace } from './marketplace';
export type { KnowledgeListing } from './marketplace';
export { defaultConfig, parseConfig, validateConfig, registryUrlProblem, ConfigError } from './config';
export type { OCPAgentConfig } from './config';
export { sha256, sha256Hex, sha3_256Hex, randomUUID, fnmatchcase, base64url, toHex, fromHex, utf8 } from './util';
export * from './constants';
