// Record drawer history: only the changes of this record set, newest first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { recordHistory } from '../src/lib/recordHistory.ts';
import type { AuditEntry } from '../src/lib/types.ts';

const actor = { subject: 'identity-center:jean@example.com', name: 'Jean', category: 'human' } as AuditEntry['actor'];
const entry = (request_id: string, time: string, changes?: AuditEntry['changes']): AuditEntry => ({
  time, request_id, actor, action: 'applyRRsets', zone: 'homebox.fr', decision: 'allow', changes,
});

test('a bulk entry keeps only the change of this record set', () => {
  const bulk = entry('bulk', '2026-11-01T10:00:00Z', [
    { op: 'adopt', host: '20240621150923pm._domainkey', type: 'TXT' },
    { op: 'adopt', host: '_dmarc', type: 'TXT' },
    { op: 'adopt', host: '_dmarc', type: 'CNAME' },
    { op: 'adopt', host: '21884269.contact', type: 'TXT' },
  ]);
  const got = recordHistory([bulk], '_dmarc', 'txt');
  assert.equal(got.length, 1);
  assert.deepEqual(got[0]!.changes, [{ op: 'adopt', host: '_dmarc', type: 'TXT' }]);
  assert.equal(bulk.changes!.length, 4, 'the source entry is not mutated');
});

test('entries without a change of this record set are dropped, the rest sorted newest first', () => {
  const got = recordHistory(
    [
      entry('old', '2026-10-01T10:00:00Z', [{ op: 'create', host: '@', type: 'A' }]),
      entry('read', '2026-12-01T10:00:00Z'),
      entry('other', '2026-12-02T10:00:00Z', [{ op: 'update', host: 'www', type: 'A' }]),
      entry('new', '2026-11-01T10:00:00Z', [{ op: 'update', host: '', type: 'A' }]),
    ],
    '@',
    'A',
  );
  assert.deepEqual(got.map((e) => e.request_id), ['new', 'old']);
});
