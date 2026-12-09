// Role comparison of the policy page: a role shows a right only if its rules grant it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { covers } from '../src/components/kpolicy/roleRights.ts';
import type { Permission } from '../src/lib/types.ts';

const P = (zones: string[], o: Partial<Permission> = {}): Permission =>
  ({ role: 'r', zones, actions: ['dns.record.write'], hosts: [], types: [], ...o }) as Permission;

test('several rules together cover one broader rule', () => {
  assert.equal(covers([P(['a.com']), P(['b.com'])], P(['a.com', 'b.com'])), true);
  assert.equal(covers([P(['a.com'])], P(['a.com', 'b.com'])), false);
});

test('a single label wildcard does not cover a multi label one', () => {
  assert.equal(covers([P(['a.com'], { hosts: ['*.dev'] })], P(['a.com'], { hosts: ['**.dev'] })), false);
  assert.equal(covers([P(['a.com'], { hosts: ['**.dev'] })], P(['a.com'], { hosts: ['*.dev'] })), true);
  assert.equal(covers([P(['a.com'], { hosts: ['*.dev'] })], P(['a.com'], { hosts: ['x.dev'] })), true);
  assert.equal(covers([P(['a.com'], { hosts: ['x.dev'] })], P(['a.com'], { hosts: ['*.dev'] })), false);
});

test('types compare without case, all types only by all types', () => {
  assert.equal(covers([P(['a.com'], { types: ['txt'] })], P(['a.com'], { types: ['TXT'] })), true);
  assert.equal(covers([P(['a.com'], { types: ['A', 'TXT'] })], P(['a.com'])), false);
  assert.equal(covers([P(['*'])], P(['a.com'], { types: ['MX'] })), true);
});

test('another action is never covered', () => {
  assert.equal(covers([P(['*'])], P(['a.com'], { actions: ['dns.record.adopt'] })), false);
});
