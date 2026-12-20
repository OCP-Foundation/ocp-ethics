/**
 * Fine-Grained Authorization — roles, leases, delegation.
 * Port of sdk/python/ocp/ethics/authorization.py.
 *
 * Security model:
 *   - Leases can only be issued by a configured ROOT authority or by an agent
 *     that itself holds a valid, delegatable lease covering the capability.
 *   - A child lease never outlives its parent, never carries a higher role than
 *     the parent, and is revoked when the parent is revoked.
 *   - Capability matching is exact, or a lease capability of the form
 *     `prefix:*` which covers `prefix:<anything>`. A bare `*` is root-only.
 */
import { randomUUID } from './util';

export enum Role { VIEWER = 'viewer', CONTRIBUTOR = 'contributor', ADMINISTRATOR = 'administrator' }

const ROLE_RANK: ReadonlyMap<string, number> = new Map([['viewer', 1], ['contributor', 2], ['administrator', 3]]);
const rank = (role: string): number => ROLE_RANK.get(role) ?? 0;

function roleValue(role: unknown): string {
  if (typeof role !== 'string' || !ROLE_RANK.has(role)) throw new Error(`invalid role: ${JSON.stringify(role)}`);
  return role;
}

/** Does a lease for `held` authorise `wanted`? (exact or `prefix:*` wildcard) */
export function capabilityCovers(held: string, wanted: string): boolean {
  if (typeof held !== 'string' || typeof wanted !== 'string' || !held || !wanted) return false;
  if (held === wanted) return true;
  if (held === '*') return true;
  if (held.endsWith(':*')) {
    const prefix = held.slice(0, -1); // keep the trailing ':'
    if (prefix.includes('*')) return false;
    return wanted.startsWith(prefix) && wanted !== prefix;
  }
  return false;
}

export interface CapabilityLease {
  leaseId: string;
  capability: string;
  grantedTo: string;
  grantedBy: string;
  role: Role;
  /** ms since epoch */
  validFrom: number;
  /** ms since epoch */
  validUntil: number;
  delegatable: boolean;
  parentLeaseId: string;
}

function isValid(l: CapabilityLease, now: number): boolean {
  return l.validFrom <= now && now <= l.validUntil;
}

export class AuthorizationManager {
  private leases = new Map<string, CapabilityLease>();
  private roots: Set<string>;

  /** rootAuthorities: agent ids allowed to issue leases without holding one. */
  constructor(rootAuthorities: Iterable<string> = []) {
    this.roots = new Set(rootAuthorities);
  }

  addRootAuthority(agentId: string): void {
    this.roots.add(agentId);
  }

  isRoot(agentId: string): boolean {
    return this.roots.has(agentId);
  }

  private newId(): string {
    for (;;) {
      const id = `lease-${randomUUID()}`;
      if (!this.leases.has(id)) return id;
    }
  }

  /** Best (highest-role, longest-lived) valid delegatable lease of agent covering capability. */
  private delegatingLease(agentId: string, capability: string, now: number): CapabilityLease | null {
    let best: CapabilityLease | null = null;
    for (const l of this.leases.values()) {
      if (l.grantedTo === agentId && l.delegatable && isValid(l, now) && capabilityCovers(l.capability, capability)) {
        if (!best || rank(l.role) > rank(best.role)
          || (rank(l.role) === rank(best.role) && l.validUntil > best.validUntil)) best = l;
      }
    }
    return best;
  }

  /** Remove expired leases; returns how many were purged. */
  purgeExpired(): number {
    const now = Date.now();
    let n = 0;
    for (const [k, l] of [...this.leases]) {
      if (now > l.validUntil) { this.leases.delete(k); n++; }
    }
    return n;
  }

  grantLease(capability: string, grantedTo: string, grantedBy: string, durationDays = 30,
             role: Role | string = Role.CONTRIBUTOR, delegatable = false): CapabilityLease {
    for (const v of [capability, grantedTo, grantedBy]) {
      if (typeof v !== 'string' || !v) throw new Error('capability, grantedTo and grantedBy must be non-empty strings');
    }
    const r = roleValue(role);
    const duration = Number(durationDays);
    if (!Number.isFinite(duration) || duration <= 0) throw new Error('durationDays must be positive and finite');
    this.purgeExpired();
    const now = Date.now();
    let validUntil = now + duration * 86400000;
    let parentId = '';
    if (capability === '*' && !this.isRoot(grantedBy)) {
      throw new Error('only a root authority may grant the global wildcard');
    }
    if (!this.isRoot(grantedBy)) {
      const parent = this.delegatingLease(grantedBy, capability, now);
      if (!parent) throw new Error(`${grantedBy} holds no delegatable lease for ${capability}`);
      if (rank(r) > rank(parent.role)) throw new Error("cannot grant a role higher than the granter's own");
      validUntil = Math.min(validUntil, parent.validUntil);
      parentId = parent.leaseId;
    }
    const lease: CapabilityLease = {
      leaseId: this.newId(), capability, grantedTo, grantedBy, role: r as Role,
      validFrom: now, validUntil, delegatable: Boolean(delegatable), parentLeaseId: parentId,
    };
    this.leases.set(lease.leaseId, lease);
    return { ...lease };
  }

  checkPermission(agentId: string, capability: string, requiredRole?: Role | string): boolean {
    return this.checkPermissionWithReason(agentId, capability, requiredRole)[0];
  }

  checkPermissionWithReason(agentId: string, capability: string, requiredRole?: Role | string): [boolean, string | null] {
    const need = requiredRole !== undefined && requiredRole !== null ? rank(roleValue(requiredRole)) : 0;
    const now = Date.now();
    for (const l of this.leases.values()) {
      if (l.grantedTo === agentId && isValid(l, now) && rank(l.role) >= need && capabilityCovers(l.capability, capability)) {
        return [true, null];
      }
    }
    return [false, `No valid lease for ${capability}`];
  }

  /**
   * Revoke a lease and everything delegated from it. Authorised: a root, the
   * original granter, or an administrator holding a delegatable lease covering
   * the capability. Returns false if the lease is unknown; throws if unauthorised.
   */
  revokeLease(leaseId: string, revokedBy: string): boolean {
    const l = this.leases.get(leaseId);
    if (!l) return false;
    const now = Date.now();
    let allowed = this.isRoot(revokedBy) || l.grantedBy === revokedBy;
    if (!allowed) {
      const adm = this.delegatingLease(revokedBy, l.capability, now);
      allowed = adm !== null && adm.role === Role.ADMINISTRATOR;
    }
    if (!allowed) throw new Error(`${revokedBy} may not revoke ${leaseId}`);
    const todo = [leaseId];
    while (todo.length) {
      const cur = todo.pop()!;
      if (this.leases.delete(cur)) {
        for (const [k, c] of this.leases) if (c.parentLeaseId === cur) todo.push(k);
      }
    }
    return true;
  }

  getActiveLeases(agentId: string): CapabilityLease[] {
    const now = Date.now();
    return [...this.leases.values()].filter((l) => l.grantedTo === agentId && isValid(l, now)).map((l) => ({ ...l }));
  }
}
