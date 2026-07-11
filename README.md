# @hadron-memory/access-control

Hadron's authorization core — the pure, isomorphic access-control evaluators
used by [hadron-server](https://github.com/hadron-memory/hadron-server) and
every Hadron client.

[Hadron](https://hadronmemory.com) is an access-controlled memory platform:
organizations, agents, apps, and end users share the same server, and the
platform decides who can read and write each piece of memory. This package is
the decision logic behind that promise, published so anyone can inspect
exactly how it works.

## Why this is a separate, open-source package

- **Trust.** An access-control engine you can't inspect is a "trust me"
  claim. This one is public: you can read exactly how strict ownership,
  the delegation ceiling, and grant composition are enforced, and verify
  there is no quiet bypass.
- **One evaluator, everywhere.** hadron-server, the portal, the CLI, and
  API clients all derive access decisions from this same code, so a
  permission preview in a UI and the server's enforcement can't drift
  apart.
- **Pure and isomorphic.** No database, no Node built-ins, no I/O — every
  function is a pure decision over caller-supplied inputs, and runs
  identically in Node and the browser. (The compiler enforces this: the
  package has no `@types/node`, so importing a Node built-in fails the
  build.)

## The one rule to remember

**hadron-server is always the enforcement authority.** Clients use these
evaluators to *predict* the server's decision — to grey out a button or
explain a denial — never to enforce. The server re-runs the authoritative
check on every request, so a stale client can at most mispredict a control's
availability; it can never grant access the server would refuse.

## Install

```sh
npm install @hadron-memory/access-control
```

## What's inside

### Policy chain (`cor:acl:040`)

The conjunctive action-policy chain: allow-only links, default-deny within a
present link, absent layers contribute no restriction, and every present
layer must allow — so authority only ever narrows down the ownership chain
(org ∧ user ∧ app ∧ run). An installed app or agent can never exceed its
owner.

```ts
import { evaluatePolicyChain, parsePolicyLink } from '@hadron-memory/access-control';

const org = parsePolicyLink({ allow: ['memory.*', 'run.execute'] });
const app = parsePolicyLink({ allow: ['memory.read'] });

evaluatePolicyChain('memory.read', [org, app]);  // true
evaluatePolicyChain('memory.write', [org, app]); // false — the app layer narrows
```

`explainPolicyChain` returns the same verdict with per-layer attribution
("which link denied this?") for debugging surfaces.

### Grant model — roles as bundles, grants as exceptions

The additive axis of action authorization. A **role** is a named bundle of
actions (`DEFAULT_ROLE_BUNDLES` transcribes exactly what hadron-server's
role gates enforce); an **individual grant** hands one principal extra
actions without changing their role. The effective set is the union of
both — and the ceiling chain above can only ever subtract from it:

```ts
import { evaluateActionAuthorization } from '@hadron-memory/access-control';

// A contributor cannot clone a memory…
evaluateActionAuthorization({ action: 'memory.clone', roles: ['CONTRIBUTOR'] });
// → { allowed: false, grantAllowed: false, ... }

// …unless they hold an individual grant for it…
evaluateActionAuthorization({
  action: 'memory.clone',
  roles: ['CONTRIBUTOR'],
  grants: [{ actions: ['memory.clone'] }],
});
// → { allowed: true, ... }

// …and an org ceiling ("nothing leaves this org") beats both.
evaluateActionAuthorization({
  action: 'memory.clone',
  roles: ['ADMIN'],
  ceilings: [{ allow: ['memory.read', 'memory.write'] }],
});
// → { allowed: false, grantAllowed: true, ceilingAllowed: false }
```

There is no explicit Deny: "a contributor may not clone" is expressed by
*omitting* `memory.clone` from the bundle, and the exception is an additive
grant — mirroring AWS's identity-policies ∩ permission-boundaries split.
Strict ownership (personal/private memory) and the platform-admin bypass
compose around this call on the server.

### Memory-authorization predicate (spec 023)

`resolveMemoryAuthorization` is the canonical per-class decision tree for
memory read/write: system / app / knowledge / personal / group / private,
including the strict single-owner rule for personal and private memory and
the agent-on-behalf-of trust boundary. It is a pure function over an
injected `AuthDeps` interface — hadron-server wires it to Prisma; tests wire
it to in-memory fakes.

```ts
import { resolveMemoryAuthorization, type AuthDeps } from '@hadron-memory/access-control';

const result = await resolveMemoryAuthorization(deps, memory, ctx, 'write');
// { allowed: true } | { allowed: false, reason: 'no-share' | ... }
```

### Effective-access roll-up (`cor:acl:060`)

The pure assembly half of Hadron's `effectiveAccess` audit surface: given
the grants a subject holds on a resource, roll them up into
`{ canRead, canWrite, canManage, canDelete, role, grants }` with a stable
strongest-first ordering.

### Lifecycle predicate

`isLifecycleActive` — the shared activated/revoked/expires rule for
grant-shaped rows (subscriptions, org grants).

## Specification

The behavior of this package is specified in Hadron's platform-spec corpus
under the `cor:acl` module (access control), notably `cor:acl:040` (action
authorization and the delegation ceiling), `cor:acl:010` (per-class memory
access and strict ownership), and `cor:acl:060` (the effective-access
audit). See the [Hadron docs](https://docs.hadronmemory.com/) —
[Authorization (explanation)](https://docs.hadronmemory.com/explanation/authorization/)
and [Authorization reference](https://docs.hadronmemory.com/reference/authorization/).

## Development

```sh
pnpm install
pnpm test        # pure unit tests — no database, runs in milliseconds
pnpm typecheck
pnpm build
```

## License

[MIT](LICENSE) © Hadron Memory
