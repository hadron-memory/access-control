/**
 * Unit tests for the pure effective-access roll-up (cor:acl:060).
 * The DB-loading half (per-kind grant composition) lives in hadron-server;
 * these tests pin the shared assembly semantics every consumer relies on.
 */

import { describe, it, expect } from 'vitest';
import {
  assemble,
  strength,
  isPlatformAdmin,
  NONE,
  READ,
  WRITE,
  FULL,
  type GrantWithCaps,
} from './effectiveAccess.js';

const g = (over: Partial<GrantWithCaps>): GrantWithCaps => ({
  source: 'ORG_ROLE',
  role: 'READER',
  via: null,
  caps: READ,
  ...over,
});

describe('strength — capability total order', () => {
  it('orders NONE < READ < WRITE < FULL', () => {
    expect(strength(NONE)).toBeLessThan(strength(READ));
    expect(strength(READ)).toBeLessThan(strength(WRITE));
    expect(strength(WRITE)).toBeLessThan(strength(FULL));
  });
});

describe('isPlatformAdmin', () => {
  it('true for ADMIN or OWNER, false otherwise', () => {
    expect(isPlatformAdmin(['ADMIN'])).toBe(true);
    expect(isPlatformAdmin(['OWNER'])).toBe(true);
    expect(isPlatformAdmin(['CONTRIBUTOR', 'READER'])).toBe(false);
    expect(isPlatformAdmin([])).toBe(false);
  });
});

describe('assemble — grant roll-up', () => {
  it('empty grant list means no access, role null', () => {
    const r = assemble('u1', 'hrn:memory:acme::notes', 'memory', []);
    expect(r).toMatchObject({
      canRead: false,
      canWrite: false,
      canManage: false,
      canDelete: false,
      role: null,
      grants: [],
    });
  });

  it('capabilities are the OR across all grants', () => {
    const r = assemble('u1', 'urn', 'memory', [
      g({ caps: READ }),
      g({ source: 'MEMORY_SHARE', role: 'writer', caps: WRITE }),
    ]);
    expect(r.canRead).toBe(true);
    expect(r.canWrite).toBe(true);
    expect(r.canManage).toBe(false);
    expect(r.canDelete).toBe(false);
  });

  it('grants come back strongest-first and role is the strongest label', () => {
    const r = assemble('u1', 'urn', 'memory', [
      g({ role: 'READER', caps: READ }),
      g({ role: 'ADMIN', caps: FULL }),
    ]);
    expect(r.grants.map((x) => x.role)).toEqual(['ADMIN', 'READER']);
    expect(r.role).toBe('ADMIN');
  });

  it('a capability-shaped strongest source yields role null', () => {
    const r = assemble('u1', 'urn', 'memory', [
      g({ source: 'PUBLIC_VISIBILITY', role: 'reader', caps: READ }),
    ]);
    expect(r.canRead).toBe(true);
    expect(r.role).toBeNull();
  });

  it('does not leak the caps field into the public grants', () => {
    const r = assemble('u1', 'urn', 'memory', [g({ caps: FULL })]);
    expect(Object.keys(r.grants[0]!)).toEqual(['source', 'role', 'via']);
  });
});
