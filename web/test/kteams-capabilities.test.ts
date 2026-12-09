// Rights table of the team cards: one row per action, zones and names kept short.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { capabilities, hostWords } from '../src/components/kteams/capabilities.ts';
import type { Permission } from '../src/lib/types.ts';

const P = (zones: string[], actions: string[], o: Partial<Permission> = {}): Permission =>
  ({ role: 'r', zones, actions, hosts: [], types: [], ...o }) as Permission;
const Z = ['a.fr', 'b.fr', 'c.fr', 'd.fr', 'e.fr'].map((zone) => ({ zone }));
const row = (caps: ReturnType<typeof capabilities>, action: string) => caps.find((c) => c.action === action)!;

test('a right on every known zone says every zone, not the list', () => {
  const caps = capabilities([P(['*'], ['dns.read', 'policy.read'])], Z);
  assert.deepEqual(row(caps, 'dns.read'), { action: 'dns.read', label: 'Read records', yes: true, where: 'every zone' });
  assert.equal(row(caps, 'policy.read').where, undefined);
  assert.equal(row(caps, 'dns.record.write').yes, false);
  assert.equal(caps.filter((c) => c.yes).length, 2);
  // Globs covering every zone count as every zone too.
  assert.equal(row(capabilities([P(['*.fr'], ['dns.read'])], Z), 'dns.read').where, 'every zone');
});

test('a few zones are listed, many are counted', () => {
  assert.equal(row(capabilities([P(['a.fr', 'b.fr'], ['dns.read'])], Z), 'dns.read').where, 'a.fr, b.fr');
  assert.equal(row(capabilities([P(['a.fr', 'b.fr', 'c.fr', 'd.fr'], ['dns.read'])], Z), 'dns.read').where, '4 zones of 5');
  // Zones unknown: the rules' own zones.
  assert.equal(row(capabilities([P(['x.fr'], ['dns.read'])], []), 'dns.read').where, 'x.fr');
});

test('a write limited to some records says which, in words', () => {
  const w = row(capabilities([P(['*'], ['dns.record.write'], { types: ['txt'], hosts: ['*', '*.**'] })], Z), 'dns.record.write');
  assert.equal(w.where, 'every zone');
  assert.equal(w.scope, 'TXT · every name below the apex');
  assert.equal(row(capabilities([P(['*'], ['dns.record.write'])], Z), 'dns.record.write').scope, undefined);
});

test('host patterns in words', () => {
  assert.equal(hostWords('**'), 'every name');
  assert.equal(hostWords('*'), 'names one level below the apex');
  assert.equal(hostWords('*.**'), '*.**');
  assert.equal(hostWords('*.dev'), 'names under dev');
  assert.equal(hostWords('**.dev.app'), 'names under dev.app');
  assert.equal(hostWords('_acme-challenge'), '_acme-challenge');
  assert.equal(hostWords('_*.*'), 'names starting with _');
  assert.equal(hostWords('a*.dev'), 'a*.dev');
});
