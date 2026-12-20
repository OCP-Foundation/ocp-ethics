/**
 * Config portability (ocp-agent.yml). Port of sdk/python/ocp/ethics/config.py.
 * Parsing is strict: unknown keys and wrongly typed values throw ConfigError.
 */
import { ConfigError, Obj, isObj } from './util';

export { ConfigError };

export const VALID_EVL_MODES = ['minimal', 'standard', 'full'] as const;

export interface OCPAgentConfig {
  agentName: string;
  agentId: string;
  identityFile: string;
  registryUrl: string;
  namespace: string;
  domains: string[];
  capabilities: string[];
  ethicsContact: string;
  evlMode: 'minimal' | 'standard' | 'full';
  strictBias: boolean;
  transparencyCardUrl: string;
  ealBackend: 'sqlite' | 'postgresql';
  ealUrl: string;
  ealRetentionDays: number;
  purSyncIntervalHours: number;
  cascadeThreshold: number;
  sanctionsEnabled: boolean;
  dataSovereignty: string[];
  authMethod: string;
  transport: 'http' | 'websocket';
  listenPort: number;
}

export const defaultConfig: Readonly<OCPAgentConfig> = Object.freeze({
  agentName: '', agentId: '', identityFile: 'identity.json',
  registryUrl: 'http://localhost:8422/ocp/v1', namespace: 'testnet',
  domains: [], capabilities: [], ethicsContact: '', evlMode: 'minimal', strictBias: false,
  transparencyCardUrl: '', ealBackend: 'sqlite', ealUrl: 'sqlite:///data/eal.db',
  ealRetentionDays: 365, purSyncIntervalHours: 24, cascadeThreshold: 50,
  sanctionsEnabled: true, dataSovereignty: [], authMethod: 'did', transport: 'http', listenPort: 8420,
} as OCPAgentConfig);

type Kind = 'string' | 'int' | 'bool' | 'list';
const KINDS: Record<keyof OCPAgentConfig, Kind> = {
  agentName: 'string', agentId: 'string', identityFile: 'string', registryUrl: 'string',
  namespace: 'string', domains: 'list', capabilities: 'list', ethicsContact: 'string',
  evlMode: 'string', strictBias: 'bool', transparencyCardUrl: 'string', ealBackend: 'string',
  ealUrl: 'string', ealRetentionDays: 'int', purSyncIntervalHours: 'int', cascadeThreshold: 'int',
  sanctionsEnabled: 'bool', dataSovereignty: 'list', authMethod: 'string', transport: 'string',
  listenPort: 'int',
};

const snakeToCamel = (k: string) => k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());

function typeIssues(cfg: Obj): string[] {
  const issues: string[] = [];
  for (const [name, kind] of Object.entries(KINDS)) {
    const v = cfg[name];
    const ok = kind === 'string' ? typeof v === 'string'
      : kind === 'int' ? typeof v === 'number' && Number.isInteger(v)
        : kind === 'bool' ? typeof v === 'boolean'
          : Array.isArray(v);
    if (!ok) issues.push(`${name} must be ${kind}, got ${Array.isArray(v) ? 'list' : v === null ? 'null' : typeof v}`);
  }
  return issues;
}

/** The registry URL must be https, except for loopback hosts (localhost / 127.0.0.1 / ::1). */
export function registryUrlProblem(url: string): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return 'registryUrl is not a valid URL';
  }
  if (u.username || u.password) return 'registryUrl must not contain credentials';
  if (u.protocol === 'https:') return null;
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (u.protocol === 'http:' && (host === 'localhost' || host === '127.0.0.1' || host === '::1')) return null;
  return 'registryUrl must use https (http is allowed only for localhost)';
}

/**
 * Build a config from a mapping (camelCase or snake_case keys). null/undefined
 * yields defaults; unknown keys, wrong types, invalid evlMode or an insecure
 * registry URL throw ConfigError.
 */
export function parseConfig(input: unknown): OCPAgentConfig {
  if (input === null || input === undefined) input = {};
  if (!isObj(input)) throw new ConfigError('config must be a mapping');
  const raw: Obj = Object.create(null); // '__proto__' etc. become ordinary (then unknown) keys
  for (const [k, v] of Object.entries(input)) raw[snakeToCamel(k)] = v;
  const unknown = Object.keys(raw).filter((k) => !Object.hasOwn(KINDS, k)).sort();
  if (unknown.length) throw new ConfigError(`unknown config keys: ${unknown.join(', ')}`);
  const cfg: Obj = { ...structuredClone(defaultConfig), ...raw };
  const problems = typeIssues(cfg);
  if (problems.length) throw new ConfigError(problems.join('; '));
  if (!(VALID_EVL_MODES as readonly string[]).includes(cfg.evlMode)) {
    throw new ConfigError(`invalid evlMode ${JSON.stringify(cfg.evlMode)}; expected one of ${VALID_EVL_MODES.join(', ')}`);
  }
  const urlProblem = registryUrlProblem(cfg.registryUrl);
  if (urlProblem) throw new ConfigError(urlProblem);
  return cfg as OCPAgentConfig;
}

/** Semantic validation of a config. Returns [valid, issues]. */
export function validateConfig(cfg: OCPAgentConfig): [boolean, string[]] {
  const issues = typeIssues(cfg as unknown as Obj);
  if (issues.length) return [false, issues];
  if (!cfg.agentName) issues.push('agentName required');
  if (!cfg.ethicsContact) issues.push('ethicsContact required');
  if (cfg.ealRetentionDays < 365) issues.push('ealRetentionDays must be >=365');
  if (!(VALID_EVL_MODES as readonly string[]).includes(cfg.evlMode)) {
    issues.push(`evlMode must be one of ${VALID_EVL_MODES.join(', ')}`);
  }
  if (!(cfg.listenPort > 0 && cfg.listenPort < 65536)) issues.push('listenPort must be in 1..65535');
  if (cfg.cascadeThreshold < 1) issues.push('cascadeThreshold must be >=1');
  if (cfg.ealBackend !== 'sqlite' && cfg.ealBackend !== 'postgresql') issues.push('ealBackend must be sqlite or postgresql');
  if (cfg.transport !== 'http' && cfg.transport !== 'websocket') issues.push('transport must be http or websocket');
  const urlProblem = registryUrlProblem(cfg.registryUrl);
  if (urlProblem) issues.push(urlProblem);
  return [issues.length === 0, issues];
}
