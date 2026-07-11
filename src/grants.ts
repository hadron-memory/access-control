/**
 * Grant model — the ADDITIVE half of Hadron's action authorization
 * (design:grant-model; adopting this model is the deliberate reopening of
 * decision D-2026-06-19-001, which had earlier rejected enumerated grants).
 *
 * Two independent axes decide a management action, evaluating in opposite
 * directions:
 *
 *   - GRANTS (this module, allow-only UNION) — what a principal CAN do:
 *     `effective = union(expand(roles), individualGrants)`. A role is a
 *     named bundle of actions (cor:acl:040:05) — the everyday shorthand;
 *     an individual grant hands one principal extra actions without
 *     changing their role — the exception escape hatch.
 *
 *   - CEILINGS (`policy.ts`, conjunctive NARROWING) — what a principal is
 *     CAPPED to: the org ∧ user ∧ app ∧ run policy chain (cor:acl:040:02).
 *     A ceiling can only ever subtract, so no role or grant overrides it.
 *
 *   Final decision = (action ∈ effective grants) AND (every present
 *   ceiling allows it) — `evaluateActionAuthorization` composes both.
 *
 * There is NO explicit Deny and no allow/deny precedence (cor:acl:040:01):
 * "a contributor may not clone" is expressed by OMITTING `memory.clone`
 * from the CONTRIBUTOR bundle, never by a deny rule. To let one contributor
 * clone, attach an individual grant or an extra role — purely additive.
 *
 * What this module deliberately does NOT decide (server-side composition,
 * in canonical evaluation order):
 *   1. Strict-owner classes: a `personal`/`private` memory is owner-only —
 *      no role, grant, ceiling, or platform bypass applies (cor:acl:010:02).
 *   2. The platform ADMIN/OWNER bypass for other classes.
 *   3. Grant-row liveness and scope: the caller passes only LIVE grants
 *      that apply to the org/resource in question (filter deletedAt /
 *      expiresAt / orgId in the query, the ConnectionGrant-gate pattern).
 */

import { allows, type PolicyAction, type PolicyLink } from './policy.js';

// ─── Roles as bundles ───────────────────────────────────────────────────────

/** The organization role ladder (OrgMember.role). */
export type OrgRole = 'OWNER' | 'ADMIN' | 'CONTRIBUTOR' | 'READER';

/**
 * A role→bundle map: each role names the actions it bundles. Entries use
 * the same matcher grammar as policy links (exact, `prefix.*`, `*`).
 */
export type RoleBundleMap = Readonly<Record<OrgRole, readonly string[]>>;

/**
 * Hadron's default role bundles — a FAITHFUL TRANSCRIPTION of the gates
 * hadron-server enforces today, so a server that adopts them changes no
 * behavior (P2a of the soft-introduction plan):
 *
 *   - READER      → read org knowledge/group memories (getOrgReadableMemoryIds)
 *   - CONTRIBUTOR → + write (requireMemoryWriteAccess admits org CONTRIBUTOR+)
 *   - ADMIN/OWNER → + create/clone/delete org-shared memories (createMemory,
 *                   cloneMemory, deleteMemory all gate on requireOrgRole ADMIN)
 *
 * Deliberately NOT in the bundles (v1):
 *   - run-time verbs (run.execute, llm.invoke, comm.outbound) — those stay
 *     governed by the conjunctive policy chain and the run gates;
 *   - personal/private memory creation — that is the owner path (any org
 *     member for their own memory), outside the role ladder entirely.
 *
 * The P3 target state (see the docs' authorization reference) moves
 * `memory.create` into CONTRIBUTOR while keeping `memory.clone` out — that
 * change lands as a deliberate, versioned edit to this map, never silently.
 */
export const DEFAULT_ROLE_BUNDLES: RoleBundleMap = {
  READER: ['memory.read'],
  CONTRIBUTOR: ['memory.read', 'memory.write'],
  ADMIN: ['memory.read', 'memory.write', 'memory.create', 'memory.clone', 'memory.delete'],
  OWNER: ['memory.read', 'memory.write', 'memory.create', 'memory.clone', 'memory.delete'],
} as const;

// ─── Individual grants ──────────────────────────────────────────────────────

/**
 * The shape of an individual grant as this evaluator sees it. The backing
 * row (server-side) carries principal/org scoping and lifecycle columns;
 * the caller resolves those BEFORE calling (only live, in-scope grants are
 * passed), so the pure evaluator needs only the allowed actions.
 */
export interface PrincipalGrantLike {
  /** Allowed actions — same matcher grammar as policy links. */
  actions: readonly string[];
}

// ─── Union evaluation (the additive axis) ───────────────────────────────────

/**
 * The effective allow-list of the grant axis: the union of every held
 * role's bundle and every individual grant's actions. Duplicates are
 * harmless; order is roles-then-grants for stable display.
 */
export function effectiveAllowList(
  roles: readonly OrgRole[],
  grants: readonly PrincipalGrantLike[] = [],
  bundles: RoleBundleMap = DEFAULT_ROLE_BUNDLES,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const role of roles) {
    for (const a of bundles[role] ?? []) {
      if (!seen.has(a)) {
        seen.add(a);
        out.push(a);
      }
    }
  }
  for (const g of grants) {
    for (const a of g.actions) {
      if (!seen.has(a)) {
        seen.add(a);
        out.push(a);
      }
    }
  }
  return out;
}

/**
 * Does the grant axis allow `action`? Allow-only union with default-deny:
 * the action must match some bundled or granted entry. No roles and no
 * grants ⇒ nothing is allowed.
 */
export function grantsAllow(
  action: PolicyAction,
  roles: readonly OrgRole[],
  grants: readonly PrincipalGrantLike[] = [],
  bundles: RoleBundleMap = DEFAULT_ROLE_BUNDLES,
): boolean {
  return allows({ allow: effectiveAllowList(roles, grants, bundles) }, action);
}

// ─── Combined decision (grants ∪) ∧ (ceilings ∩) ────────────────────────────

export interface ActionAuthorizationInput {
  action: PolicyAction;
  /** The principal's org roles (usually one — their OrgMember.role). */
  roles: readonly OrgRole[];
  /** Live, in-scope individual grants (liveness/scope filtered by caller). */
  grants?: readonly PrincipalGrantLike[];
  /** Role→bundle map; defaults to Hadron's DEFAULT_ROLE_BUNDLES. */
  bundles?: RoleBundleMap;
  /**
   * The ceiling chain (org ∧ user ∧ app ∧ run policy links), exactly as
   * passed to `evaluatePolicyChain`. Absent/null layers restrict nothing.
   */
  ceilings?: ReadonlyArray<PolicyLink | null | undefined>;
}

export interface ActionAuthorizationResult {
  /** The verdict: grant axis allowed AND every present ceiling allowed. */
  allowed: boolean;
  /** Whether the additive axis (roles ∪ grants) allowed the action. */
  grantAllowed: boolean;
  /** Whether the narrowing axis (the policy chain) allowed the action. */
  ceilingAllowed: boolean;
  /** The effective allow-list the grant axis evaluated, for display. */
  effectiveAllow: string[];
}

/**
 * The canonical two-axis decision for a management action:
 *
 *   allowed = (action ∈ union(roles, grants)) ∧ (every present ceiling allows)
 *
 * This mirrors AWS's identity-policies ∩ permission-boundaries split. The
 * caller composes strict ownership and the platform-admin bypass AROUND
 * this call (see the module doc's evaluation order).
 */
export function evaluateActionAuthorization(
  input: ActionAuthorizationInput,
): ActionAuthorizationResult {
  const effectiveAllow = effectiveAllowList(
    input.roles,
    input.grants ?? [],
    input.bundles ?? DEFAULT_ROLE_BUNDLES,
  );
  const grantAllowed = allows({ allow: effectiveAllow }, input.action);
  const ceilingAllowed = (input.ceilings ?? []).every(
    (l) => l == null || allows(l, input.action),
  );
  return {
    allowed: grantAllowed && ceilingAllowed,
    grantAllowed,
    ceilingAllowed,
    effectiveAllow,
  };
}
