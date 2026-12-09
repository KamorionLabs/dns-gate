// Journal revert: the inverse of an applied write is staged, never written.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inverse, revertable } from '../src/components/kjournal/revert.ts';
import { isDrift } from '../src/lib/journal.ts';
import type { AuditEntry, RRset } from '../src/lib/types.ts';

const actor = { subject: 'alice@example.com', category: 'human' } as AuditEntry['actor'];
const entry = (changes: AuditEntry['changes'], decision: AuditEntry['decision'] = 'allow'): AuditEntry => ({
  time: '2026-12-01T10:00:00Z', request_id: 'r1', actor, action: 'applyRRsets', zone: 'example.com', decision, changes,
});
const rr = (host: string, type: string, ttl: number, values: string[]): RRset =>
  ({ host, type, ttl, values, hash: `${host}-${values.join()}`, status: 'managed', protected: false, adopted: false });

test('only applied record writes carrying their previous values are revertable', () => {
  const upd = { op: 'update' as const, host: 'www', type: 'A', old_ttl: 300, old_values: ['1.1.1.1'], new_ttl: 300, new_values: ['2.2.2.2'] };
  assert.equal(revertable(entry([upd])), true);
  assert.equal(revertable(entry([upd], 'deny')), false);
  assert.equal(revertable(entry([{ ...upd, old_values: undefined }])), false);
  assert.equal(revertable(entry([{ op: 'adopt', host: 'www', type: 'A' }])), false);
  assert.equal(revertable(entry([{ ...upd, new_alias: { target: 'x' } as never }])), false);
});

test('the inverse is staged against the zone as it is now', () => {
  const e = entry([
    { op: 'update', host: 'www', type: 'A', old_ttl: 300, old_values: ['1.1.1.1'], new_ttl: 600, new_values: ['2.2.2.2'] },
    { op: 'create', host: 'api', type: 'CNAME', new_ttl: 300, new_values: ['www'] },
    { op: 'delete', host: 'old', type: 'TXT', old_ttl: 60, old_values: ['"v"'] },
  ]);
  const www = rr('www', 'A', 600, ['2.2.2.2']);
  const api = rr('api', 'CNAME', 300, ['www']);
  const got = inverse(e, [www, api])!;
  assert.deepEqual(got, [
    { kind: 'delete', host: 'api', type: 'CNAME', before: api },
    { kind: 'update', host: 'www', type: 'A', ttl: 300, values: ['1.1.1.1'], before: www },
    { kind: 'create', host: 'old', type: 'TXT', ttl: 60, values: ['"v"'] },
  ]);
  // a later change to any record set blocks the revert
  assert.equal(inverse(e, [rr('www', 'A', 600, ['3.3.3.3']), api]), null);
  assert.equal(inverse(e, [www, api, rr('old', 'TXT', 60, ['"w"'])]), null);
});

test('a detected drift is not shown as applied', () => {
  const taint = entry([{ op: 'taint', host: 'shop', type: 'CNAME', old_ttl: 600, old_values: ['a.'], new_ttl: 600, new_values: ['b.'] }]);
  assert.equal(isDrift(taint), true);
  assert.equal(revertable(taint), false);
  assert.equal(isDrift(entry([{ op: 'update', host: 'shop', type: 'CNAME', old_ttl: 600, old_values: ['a.'], new_ttl: 600, new_values: ['b.'] }])), false);
  assert.equal(isDrift(entry([{ op: 'taint', host: 'shop', type: 'CNAME' }], 'deny')), false);
});
