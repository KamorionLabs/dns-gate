// Wording of the role rights of the Kamorion policy page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { roleRights } from '../src/components/kpolicy/roleRights.ts';
import { collapseZones, hostWords } from '../src/components/kpolicy/rightsText.ts';
import type { EffectivePolicy, Permission, Role } from '../src/lib/types.ts';

const ZONES = ['a.fr', 'b.de', 'c.ch'];

const policy = (roles: Record<string, Role>, zones = ZONES) =>
  ({ base: { zones, document: { roles, groups: {}, bindings: [], virtual_keys: [] } } }) as unknown as EffectivePolicy;

const W = (zones: string[], records?: { hosts?: string[]; types?: string[] }): Role => ({ rules: [{ zones, actions: ['dns.record.write'], ...(records ? { records } : {}) }] }) as Role;

test('a zone list selecting every managed zone reads every zone', () => {
  const p = { role: 'r', zones: ['a.fr', '*.de', 'c.ch'], actions: ['dns.read'], hosts: [], types: [] } as Permission;
  assert.deepEqual(collapseZones(p, ZONES).zones, ['*']);
  assert.deepEqual(collapseZones(p, [...ZONES, 'd.it']).zones, p.zones);
  assert.deepEqual(roleRights(policy({ w: W(ZONES) })).can['w'], ['Write records in every zone']);
});

test('host patterns read as words', () => {
  assert.deepEqual(hostWords(['**']), []);
  assert.deepEqual(hostWords(['*', '*.**', '@']), []);
  assert.deepEqual(hostWords(['*', '*.**']), ['every name below the root']);
  assert.deepEqual(hostWords(['@', '_acme-challenge.**']), ['the root', '_acme-challenge.**']);
  assert.deepEqual(roleRights(policy({ w: W(ZONES, { hosts: ['*', '*.**'], types: ['A', 'CNAME'] }) })).can['w'], [
    'Write A, CNAME records matching every name below the root in every zone',
  ]);
});

test('a partial write right names the rest, not the broader right', () => {
  const r = roleRights(policy({ admin: W(['*']), it: W(ZONES, { hosts: ['*', '*.**'], types: ['A', 'AAAA', 'CNAME', 'TXT'] }), one: W(['a.fr']) }));
  assert.deepEqual(r.cannot['it'], ['Write other record types (MX, NS, SRV, CAA, …)', 'Write at the root']);
  assert.deepEqual(r.cannot['one'], ['Write in the other zones']);
  assert.deepEqual(r.cannot['admin'], []);
});

test('a right the role lacks entirely stays a whole line', () => {
  const r = roleRights(policy({ admin: W(['*']), reader: { rules: [{ zones: ['*'], actions: ['policy.read'] }] } as Role }));
  assert.deepEqual(r.cannot['reader'], ['Write records in every zone']);
});
