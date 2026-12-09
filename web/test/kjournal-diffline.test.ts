// Journal rows in the Kamorion look: compact diff line and activity tabs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { diffLine, fullName, inKind, kindFromDecision } from '../src/components/kjournal/diffline.ts';
import type { AuditEntry } from '../src/lib/types.ts';

test('a change reads as TTL, then added and removed values, capped', () => {
  assert.deepEqual(diffLine({ op: 'update', host: 'www', type: 'A', old_ttl: 3600, old_values: ['1.1.1.1', '3.3.3.3'], new_ttl: 600, new_values: ['2.2.2.2', '3.3.3.3'] }), [
    { k: 'ttl', from: 3600, to: 600 },
    { k: 'add', v: '2.2.2.2' },
    { k: 'del', v: '1.1.1.1' },
  ]);
  const many = diffLine({ op: 'create', host: 'mx', type: 'MX', new_ttl: 300, new_values: ['10 a', '20 b', '30 c', '40 d', '50 e'] });
  assert.deepEqual(many.slice(3), [{ k: 'more', n: 2 }]);
  assert.deepEqual(diffLine({ op: 'update', host: 'a', type: 'CNAME', old_type: 'A', old_ttl: 60, new_ttl: 60, old_values: ['x'], new_values: ['x'] }), [{ k: 'type', from: 'A', to: 'CNAME' }]);
  assert.equal(fullName('@', 'example.com'), 'example.com');
  assert.equal(fullName('www', 'example.com'), 'www.example.com');
});

test('tabs sort entries by kind; old decision links land on the nearest tab', () => {
  const e = (decision: AuditEntry['decision'], ops: string[], action = 'applyRRsets') =>
    ({ time: '', request_id: 'r', actor: { subject: 's', name: '', category: 'human' }, action, decision, changes: ops.map((op) => ({ op, host: 'a', type: 'A' })) }) as AuditEntry;
  assert.equal(inKind(e('allow', ['create']), 'change'), true);
  assert.equal(inKind(e('allow', ['adopt']), 'change'), false);
  assert.equal(inKind(e('allow', ['adopt']), 'transfer'), true);
  assert.equal(inKind(e('allow', [], 'gate.transfer.propose'), 'transfer'), true);
  assert.equal(inKind(e('deny', ['create']), 'change'), false);
  assert.equal(inKind(e('error', ['create']), 'refused'), true);
  assert.equal(inKind(e('allow', ['taint']), ''), true);
  assert.equal(kindFromDecision('deny'), 'refused');
  assert.equal(kindFromDecision('allow'), 'change');
  assert.equal(kindFromDecision(''), '');
});
