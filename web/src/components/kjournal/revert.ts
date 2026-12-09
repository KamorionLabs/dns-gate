// Reverting a journal entry never writes: it stages the inverse changes in the
// zone, where they go through the usual review, plan and apply. ZoneView picks
// the staged changes up from session storage (takeStaged) when it opens.
import type { AuditEntry, Change, RRset } from '../../lib/types';
import { stage, type StagedChange } from '../../lib/staging';
import { isForward, sameForward } from '../../lib/forwards';

/** Whether a change carries both sides a revert needs (staged changes hold no alias). */
function invertible(c: Change): boolean {
  if (c.old_alias || c.new_alias) return false;
  const fwd = isForward(c);
  const hasNew = fwd ? !!c.new_forward : !!c.new_values?.length && c.new_ttl != null;
  const hasOld = fwd ? !!c.old_forward : !!c.old_values?.length && c.old_ttl != null;
  if (c.op === 'create') return hasNew;
  if (c.op === 'update') return hasNew && hasOld;
  if (c.op === 'delete') return hasOld;
  return false; // adoption, drift, expiry, transfer: not record writes
}

/** Whether an entry is an applied record write the journal can offer to revert. */
export const revertable = (e: AuditEntry): boolean =>
  e.decision === 'allow' && !!e.zone && !!e.changes?.length && e.changes.every(invertible);

const sameSet = (a: string[], b: string[]) => a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n');

/** Whether a record set is still exactly what the change left. */
const isAfter = (r: RRset, c: Change) =>
  isForward(c) ? sameForward(r.forward, c.new_forward) : !r.alias && r.ttl === c.new_ttl && sameSet(r.values, c.new_values ?? []);

/**
 * The inverse of an entry against the zone as read now, or null when a record
 * set changed since (reverting would then overwrite a later change).
 * Each change keeps the fresh record set as its base, so the plan carries the
 * content hash precondition.
 */
export function inverse(e: AuditEntry, rrsets: RRset[]): StagedChange[] | null {
  const out: StagedChange[] = [];
  for (const c of e.changes ?? []) {
    const cur = rrsets.find((r) => r.host === c.host && r.type === c.type);
    const old = isForward(c) ? { forward: c.old_forward } : { ttl: c.old_ttl, values: c.old_values };
    if (c.op === 'delete') {
      if (cur) return null;
      out.push({ kind: 'create', host: c.host, type: c.type, ...old });
    } else {
      if (!cur || !isAfter(cur, c)) return null;
      out.push(c.op === 'create' ? { kind: 'delete', host: c.host, type: c.type, before: cur } : { kind: 'update', host: c.host, type: c.type, ...old, before: cur });
    }
  }
  // deletes first: undoing a type change (A to CNAME) removes the CNAME before the A comes back
  return out.sort((a, b) => Number(a.kind !== 'delete') - Number(b.kind !== 'delete'));
}

/** Adds the inverse changes to what may already be staged for the zone. */
export const mergeStaged = (staged: StagedChange[], add: StagedChange[]) => add.reduce(stage, staged);
