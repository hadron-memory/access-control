/**
 * @hadron-memory/access-control — Hadron's authorization core.
 *
 * Pure, isomorphic decision logic over caller-supplied inputs: no database,
 * no Node built-ins, no I/O. hadron-server wires these evaluators to its
 * Prisma-backed loaders and is ALWAYS the enforcement authority; every other
 * consumer (portal, CLI, clients) uses them to PREDICT the server's decision
 * for UX (cor:acl:040:03 — an upstream allow is a floor, never final).
 */

// Conjunctive policy chain — the cor:acl:040 ceiling (org ∧ user ∧ app ∧ run).
export {
  type PolicyAction,
  type PolicyLink,
  type PolicyLayerVerdict,
  parsePolicyLink,
  allows,
  evaluatePolicyChain,
  explainPolicyChain,
} from './policy.js';

// Grant model — the additive axis (roles-as-bundles ∪ individual grants)
// and its composition with the ceiling chain (design:grant-model).
export {
  type OrgRole,
  type RoleBundleMap,
  type PrincipalGrantLike,
  type ActionAuthorizationInput,
  type ActionAuthorizationResult,
  DEFAULT_ROLE_BUNDLES,
  effectiveAllowList,
  grantsAllow,
  evaluateActionAuthorization,
} from './grants.js';

// Shared lifecycle predicate for grant-shaped rows (activated/revoked/expires).
export { type LifecycleLike, isLifecycleActive } from './lifecycle.js';

// Canonical memory-authorization predicate (spec 023) over injected AuthDeps.
export {
  type Op,
  type AuthContext,
  type AuthAllow,
  type AuthDeny,
  type AuthResult,
  type MemoryForAuth,
  type AuthDeps,
  resolveMemoryAuthorization,
} from './memoryAuthorization.js';

// Effective-access roll-up — the pure half of cor:acl:060.
export {
  type ResourceKind,
  type AccessSource,
  type AccessGrant,
  type EffectiveAccessResult,
  type Subject,
  type Caps,
  type GrantWithCaps,
  NONE,
  READ,
  WRITE,
  FULL,
  strength,
  CAPABILITY_SOURCES,
  isPlatformAdmin,
  assemble,
} from './effectiveAccess.js';
