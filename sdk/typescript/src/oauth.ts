/**
 * OAuth 2.1 helpers — enterprise SSO on-ramp. Port of sdk/python/ocp/ethics/oauth.py.
 */
import { Obj, base64url, isObj, nowSeconds, randomBytes, sha256, sha256Hex, timingSafeEqualStr, utf8 } from './util';

const INSPECT = Symbol.for('nodejs.util.inspect.custom');

/**
 * OAuth client configuration. `clientSecret` is stored as a non-enumerable
 * property and is redacted in toString(), toJSON(), console.log and
 * JSON.stringify so it cannot leak through logging or serialisation.
 */
export class OAuthConfig {
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly clientId: string;
  readonly scopes: string[];
  readonly redirectUri: string;
  declare readonly clientSecret?: string;

  constructor(args: {
    authorizationEndpoint: string; tokenEndpoint: string; clientId: string;
    clientSecret?: string; scopes?: string[]; redirectUri?: string;
  }) {
    this.authorizationEndpoint = args.authorizationEndpoint;
    this.tokenEndpoint = args.tokenEndpoint;
    this.clientId = args.clientId;
    this.scopes = [...(args.scopes ?? [])];
    this.redirectUri = args.redirectUri ?? 'http://localhost:8423/oauth/callback';
    Object.defineProperty(this, 'clientSecret', {
      value: args.clientSecret, enumerable: false, writable: false, configurable: false,
    });
  }

  private redacted(): Obj {
    return {
      authorizationEndpoint: this.authorizationEndpoint, tokenEndpoint: this.tokenEndpoint,
      clientId: this.clientId, clientSecret: this.clientSecret ? '[REDACTED]' : undefined,
      scopes: this.scopes, redirectUri: this.redirectUri,
    };
  }

  toJSON(): Obj { return this.redacted(); }
  toString(): string {
    return `OAuthConfig(${JSON.stringify(this.redacted())})`;
  }
  [INSPECT](): string { return this.toString(); }
}

export class OAuthToDIDMapper {
  private map = new Map<string, string>();

  // JSON tuple key: unambiguous even if provider/subject contain ':' or other separators
  private static key(subject: string, provider: string): string {
    return JSON.stringify([provider, subject]);
  }

  getOrCreateDID(subject: string, provider: string): string {
    if (typeof subject !== 'string' || !subject || typeof provider !== 'string' || !provider) {
      throw new Error('subject and provider must be non-empty strings');
    }
    const k = OAuthToDIDMapper.key(subject, provider);
    let did = this.map.get(k);
    if (!did) {
      did = `did:ocp:oauth:${sha256Hex(utf8(k)).slice(0, 32)}`;
      this.map.set(k, did);
    }
    return did;
  }

  resolve(subject: string, provider: string): string | undefined {
    return this.map.get(OAuthToDIDMapper.key(subject, provider));
  }
}

const ASCII_RE = /^[\x00-\x7f]*$/;

/** PKCE (RFC 7636) with the S256 method. */
export class PKCEChallenge {
  /** S256: BASE64URL(SHA256(ASCII(code_verifier))) without padding (43 chars). */
  static challengeFor(verifier: string): string {
    if (typeof verifier !== 'string' || !ASCII_RE.test(verifier)) throw new Error('code_verifier must be ASCII');
    return base64url(sha256(utf8(verifier)));
  }

  /** Returns [codeVerifier, codeChallenge]; the verifier is 86 URL-safe chars from 64 random bytes. */
  static generate(): [string, string] {
    const v = base64url(randomBytes(64));
    return [v, PKCEChallenge.challengeFor(v)];
  }

  static verify(verifier: string, challenge: string): boolean {
    if (typeof verifier !== 'string' || typeof challenge !== 'string') return false;
    if (verifier.length < 43 || verifier.length > 128) return false;
    if (!/^[A-Za-z0-9\-._~]+$/.test(verifier)) return false;
    return timingSafeEqualStr(PKCEChallenge.challengeFor(verifier), challenge);
  }

  /** Unguessable `state` value for CSRF protection (256 bits). */
  static generateState(): string {
    return base64url(randomBytes(32));
  }

  static generateNonce(): string {
    return base64url(randomBytes(32));
  }
}

/**
 * Validate OIDC ID-token claims (iss, aud, exp, nonce, nbf/iat). Fails closed.
 * Signature verification is delegated to a REQUIRED `verifier`
 * (`verifier(token) -> claims`, must throw on a bad signature). Without one,
 * `validateToken` always rejects.
 */
export class IDTokenValidator {
  constructor(
    private readonly issuer: string,
    private readonly audience: string,
    private readonly verifier?: (token: string) => Obj | Promise<Obj>,
    private readonly leeway = 60,
    private readonly clock: () => number = nowSeconds,
  ) {}

  /** Claims-only checks (caller is responsible for signature verification). */
  checkClaims(claims: unknown, expectedNonce?: string): [boolean, string | null] {
    if (!isObj(claims)) return [false, 'claims must be an object'];
    if (typeof claims.iss !== 'string' || !timingSafeEqualStr(claims.iss, this.issuer)) return [false, 'issuer mismatch'];
    const aud = claims.aud;
    const auds = typeof aud === 'string' ? [aud] : aud;
    if (!Array.isArray(auds) || !auds.length || !auds.every((a) => typeof a === 'string')) {
      return [false, 'missing or malformed aud'];
    }
    if (!auds.includes(this.audience)) return [false, 'audience mismatch'];
    if (auds.length > 1 && claims.azp !== this.audience) return [false, 'azp must equal client_id when aud has multiple values'];
    const now = this.clock();
    const exp = claims.exp;
    if (typeof exp !== 'number' || !Number.isFinite(exp)) return [false, 'missing or malformed exp'];
    if (now > exp + this.leeway) return [false, 'token expired'];
    for (const name of ['nbf', 'iat']) {
      const v = claims[name];
      if (v !== undefined && v !== null) {
        if (typeof v !== 'number' || !Number.isFinite(v)) return [false, `malformed ${name}`];
        if (v > now + this.leeway) return [false, `${name} in the future`];
      }
    }
    if (typeof claims.sub !== 'string' || !claims.sub) return [false, 'missing sub'];
    if (expectedNonce !== undefined) {
      if (typeof claims.nonce !== 'string' || !timingSafeEqualStr(claims.nonce, expectedNonce)) return [false, 'nonce mismatch'];
    }
    return [true, null];
  }

  /** Verify the signature via the verifier and check claims. */
  async validateToken(token: string, expectedNonce: string): Promise<[boolean, string | null, Obj | null]> {
    if (!this.verifier) return [false, 'no signature verifier configured (fail closed)', null];
    if (!expectedNonce) return [false, 'expectedNonce is required', null];
    let claims: Obj;
    try {
      claims = await this.verifier(token);
    } catch {
      return [false, 'signature verification failed', null];
    }
    const [ok, reason] = this.checkClaims(claims, expectedNonce);
    return [ok, reason, ok ? claims : null];
  }
}
