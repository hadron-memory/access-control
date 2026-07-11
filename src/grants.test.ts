/**
 * Grant model — the additive axis and its composition with the ceiling
 * chain (design:grant-model). The headline scenario throughout: a
 * CONTRIBUTOR can read and write but NOT clone; an individual grant (or an
 * extra role) adds clone; an org ceiling takes it away from everyone.
 */

import { describe, it, expect } from 'vitest';
import {
  DEFAULT_ROLE_BUNDLES,
  effectiveAllowList,
  grantsAllow,
  evaluateActionAuthorization,
} from './grants.js';

describe('DEFAULT_ROLE_BUNDLES — faithful transcription of today’s gates', () => {
  it('READER: read only', () => {
    expect(grantsAllow('memory.read', ['READER'])).toBe(true);
    expect(grantsAllow('memory.write', ['READER'])).toBe(false);
  });

  it('CONTRIBUTOR: read + write, but NOT create/clone/delete', () => {
    expect(grantsAllow('memory.read', ['CONTRIBUTOR'])).toBe(true);
    expect(grantsAllow('memory.write', ['CONTRIBUTOR'])).toBe(true);
    expect(grantsAllow('memory.create', ['CONTRIBUTOR'])).toBe(false);
    expect(grantsAllow('memory.clone', ['CONTRIBUTOR'])).toBe(false);
    expect(grantsAllow('memory.delete', ['CONTRIBUTOR'])).toBe(false);
  });

  it('ADMIN and OWNER: full memory management', () => {
    for (const role of ['ADMIN', 'OWNER'] as const) {
      for (const action of [
        'memory.read',
        'memory.write',
        'memory.create',
        'memory.clone',
        'memory.delete',
      ] as const) {
        expect(grantsAllow(action, [role])).toBe(true);
      }
    }
  });

  it('run-time verbs are NOT bundled (they stay ceiling-governed in v1)', () => {
    expect(grantsAllow('run.execute', ['OWNER'])).toBe(false);
    expect(grantsAllow('llm.invoke', ['ADMIN'])).toBe(false);
  });

  it('no roles and no grants ⇒ default-deny', () => {
    expect(grantsAllow('memory.read', [])).toBe(false);
  });
});

describe('individual grants — the additive exception', () => {
  it('a memory.clone grant lets a CONTRIBUTOR clone without a role change', () => {
    const grants = [{ actions: ['memory.clone'] }];
    expect(grantsAllow('memory.clone', ['CONTRIBUTOR'], grants)).toBe(true);
    // …and adds nothing else.
    expect(grantsAllow('memory.delete', ['CONTRIBUTOR'], grants)).toBe(false);
  });

  it('an extra role works like a grant bundle (union across roles)', () => {
    // A custom "Librarian" bundle assigned alongside CONTRIBUTOR.
    const bundles = {
      ...DEFAULT_ROLE_BUNDLES,
      READER: ['memory.read', 'memory.clone'], // stand-in for a custom role slot
    };
    expect(grantsAllow('memory.clone', ['CONTRIBUTOR', 'READER'], [], bundles)).toBe(true);
  });

  it('grants support the matcher grammar (prefix.* and *)', () => {
    expect(grantsAllow('memory.clone', [], [{ actions: ['memory.*'] }])).toBe(true);
    expect(grantsAllow('run.execute', [], [{ actions: ['*'] }])).toBe(true);
    expect(grantsAllow('run.execute', [], [{ actions: ['memory.*'] }])).toBe(false);
  });

  it('effectiveAllowList unions and dedupes, roles first', () => {
    expect(
      effectiveAllowList(['CONTRIBUTOR'], [{ actions: ['memory.write', 'memory.clone'] }]),
    ).toEqual(['memory.read', 'memory.write', 'memory.clone']);
  });
});

describe('evaluateActionAuthorization — (grants ∪) ∧ (ceilings ∩)', () => {
  it('a ceiling vetoes a role-granted action for everyone (read yes, clone-out no)', () => {
    // Org ceiling: memory may be read and written but never cloned out.
    const orgCeiling = { allow: ['memory.read', 'memory.write'] };
    const admin = evaluateActionAuthorization({
      action: 'memory.clone',
      roles: ['ADMIN'],
      ceilings: [orgCeiling],
    });
    expect(admin.grantAllowed).toBe(true);
    expect(admin.ceilingAllowed).toBe(false);
    expect(admin.allowed).toBe(false);
    // Reading is unaffected.
    expect(
      evaluateActionAuthorization({
        action: 'memory.read',
        roles: ['CONTRIBUTOR'],
        ceilings: [orgCeiling],
      }).allowed,
    ).toBe(true);
  });

  it('a ceiling cannot GRANT: permissive chain + missing grant still denies', () => {
    const r = evaluateActionAuthorization({
      action: 'memory.clone',
      roles: ['CONTRIBUTOR'],
      ceilings: [{ allow: ['*'] }],
    });
    expect(r.grantAllowed).toBe(false);
    expect(r.ceilingAllowed).toBe(true);
    expect(r.allowed).toBe(false);
  });

  it('an individual grant survives an absent ceiling but not a present one', () => {
    const grants = [{ actions: ['memory.clone'] }];
    expect(
      evaluateActionAuthorization({ action: 'memory.clone', roles: ['CONTRIBUTOR'], grants })
        .allowed,
    ).toBe(true);
    expect(
      evaluateActionAuthorization({
        action: 'memory.clone',
        roles: ['CONTRIBUTOR'],
        grants,
        ceilings: [{ allow: ['memory.read', 'memory.write'] }],
      }).allowed,
    ).toBe(false);
  });

  it('absent/null ceiling layers restrict nothing (chain semantics preserved)', () => {
    const r = evaluateActionAuthorization({
      action: 'memory.write',
      roles: ['CONTRIBUTOR'],
      ceilings: [null, undefined],
    });
    expect(r.allowed).toBe(true);
  });

  it('exposes the effective allow-list for display', () => {
    const r = evaluateActionAuthorization({
      action: 'memory.clone',
      roles: ['READER'],
      grants: [{ actions: ['memory.clone'] }],
    });
    expect(r.effectiveAllow).toEqual(['memory.read', 'memory.clone']);
  });
});
