/**
 * effectiveAccess — the PURE half of Hadron's "what access does user X have
 * to resource Y?" composition (hadron-server issue #323, spec cor:acl:060).
 *
 * hadron-server composes a subject's grants per resource kind by querying
 * the grant tables (OrgMember, MemoryMember, MemoryShare, AppMember,
 * AgentSubscription, …) — that DB-loading half stays in the server. What
 * lives here is everything downstream of the loaded rows: the grant/
 * capability vocabulary, the capability-strength ordering, and the
 * `assemble()` roll-up that turns a grant list into the final
 * {canRead, canWrite, canManage, canDelete, role} result.
 *
 * Keeping the roll-up here means every consumer (server, portal, CLI,
 * clients) renders an identical effective-access result from the same
 * grant rows — and the logic stays unit-testable with no database.
 *
 * Capabilities are derived from the grants, so an empty grant list always
 * means no access (all four capability bits false, role null).
 */

// ─── Public types ─────────────────────────────────────────────────────────

export type ResourceKind =
  | 'memory'
  | 'node'
  | 'app'
  | 'agent'
  | 'aiServiceConfig'
  | 'organization'
  | 'user';

export type AccessSource =
  | 'PLATFORM_ROLE'
  | 'ORG_ROLE'
  | 'MEMORY_PRINCIPAL'
  | 'MEMORY_MEMBER'
  | 'MEMORY_SHARE'
  | 'NODE_INHERITED'
  | 'APP_MEMBER'
  | 'AGENT_SUBSCRIPTION'
  | 'AICONFIG_OWNER'
  | 'USER_SELF'
  | 'PUBLIC_VISIBILITY'
  | 'PRINCIPAL_GRANT';

export interface AccessGrant {
  source: AccessSource;
  /** The role/level this particular grant confers. */
  role: string;
  /** Human label for the grant's origin (org/app/memory URN, etc.). */
  via: string | null;
}

export interface EffectiveAccessResult {
  userId: string;
  resourceUrn: string;
  resourceKind: ResourceKind;
  canRead: boolean;
  canWrite: boolean;
  canManage: boolean;
  canDelete: boolean;
  /** Highest clean role label, or null for capability-based / no access. */
  role: string | null;
  /** Strongest-first; empty means no access. */
  grants: AccessGrant[];
}

/** Subject whose access is being resolved. */
export interface Subject {
  id: string;
  roles: ('OWNER' | 'ADMIN' | 'CONTRIBUTOR' | 'READER')[];
}

// ─── Capability bits ────────────────────────────────────────────────────────

export interface Caps {
  read: boolean;
  write: boolean;
  manage: boolean;
  delete: boolean;
}

/** A grant carrying the capability bits it confers (pre-roll-up shape). */
export interface GrantWithCaps extends AccessGrant {
  caps: Caps;
}

export const NONE: Caps = { read: false, write: false, manage: false, delete: false };
export const READ: Caps = { read: true, write: false, manage: false, delete: false };
export const WRITE: Caps = { read: true, write: true, manage: false, delete: false };
export const FULL: Caps = { read: true, write: true, manage: true, delete: true };

/** Total order used to sort grants strongest-first in the result. */
export function strength(c: Caps): number {
  return (c.manage ? 8 : 0) + (c.delete ? 4 : 0) + (c.write ? 2 : 0) + (c.read ? 1 : 0);
}

/** Sources whose `role` is a capability, not a clean role label. */
export const CAPABILITY_SOURCES: ReadonlySet<AccessSource> = new Set<AccessSource>([
  'AGENT_SUBSCRIPTION',
  'PUBLIC_VISIBILITY',
  // An individual action grant confers capabilities, not a role label.
  'PRINCIPAL_GRANT',
]);

// ─── Helpers ────────────────────────────────────────────────────────────────

/** Platform-level ADMIN/OWNER check over a subject's global roles. */
export function isPlatformAdmin(roles: Subject['roles']): boolean {
  return roles.includes('ADMIN') || roles.includes('OWNER');
}

// ─── Assembly ───────────────────────────────────────────────────────────────

/**
 * Roll a grant list up into the final EffectiveAccessResult: capabilities
 * are the OR across all grants; grants are ordered strongest-first (stable
 * for equal strength); `role` is the strongest grant's label unless that
 * grant's source is capability-shaped (CAPABILITY_SOURCES), in which case
 * role is null.
 */
export function assemble(
  userId: string,
  resourceUrn: string,
  resourceKind: ResourceKind,
  grants: GrantWithCaps[],
): EffectiveAccessResult {
  // Strongest-first; stable for equal strength.
  const ordered = [...grants].sort((a, b) => strength(b.caps) - strength(a.caps));
  const caps = grants.reduce<Caps>(
    (acc, g) => ({
      read: acc.read || g.caps.read,
      write: acc.write || g.caps.write,
      manage: acc.manage || g.caps.manage,
      delete: acc.delete || g.caps.delete,
    }),
    { ...NONE },
  );

  const strongest = ordered[0];
  const role =
    strongest && !CAPABILITY_SOURCES.has(strongest.source) ? strongest.role : null;

  return {
    userId,
    resourceUrn,
    resourceKind,
    canRead: caps.read,
    canWrite: caps.write,
    canManage: caps.manage,
    canDelete: caps.delete,
    role,
    grants: ordered.map(({ source, role: r, via }) => ({ source, role: r, via })),
  };
}
