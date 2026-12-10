// The compact diff of a journal row: one line per change, the TTL and type
// that changed, then values added or removed. Text is left to the view.
import type { AuditEntry, ChangeOp } from '../../lib/types';
import type { ShownChange } from '../../lib/journal';
import { forwardText } from '../../lib/forwards';
import { isDrift } from '../../lib/journal';

export type DiffPart =
  | { k: 'type' | 'ttl'; from: string | number; to: string | number }
  | { k: 'add' | 'del'; v: string }
  | { k: 'more'; n: number };

/** What a side of a change holds, as values: records, a forward or an alias target. */
function side(c: ShownChange, s: 'old' | 'new'): string[] {
  const f = s === 'old' ? c.old_forward : c.new_forward;
  const a = s === 'old' ? c.old_alias : c.new_alias;
  return (s === 'old' ? c.old_values : c.new_values) ?? (f ? [forwardText(f)] : a ? [a.target] : []);
}

/** One change as parts: type and TTL changes first, then at most `max` added or removed values. */
export function diffLine(c: ShownChange, max = 3): DiffPart[] {
  const out: DiffPart[] = [];
  if (c.old_type && c.old_type !== c.type) out.push({ k: 'type', from: c.old_type, to: c.type });
  if (c.old_ttl != null && c.new_ttl != null && c.old_ttl !== c.new_ttl) out.push({ k: 'ttl', from: c.old_ttl, to: c.new_ttl });
  const was = side(c, 'old');
  const now = side(c, 'new');
  const vals: DiffPart[] = [
    ...now.filter((v) => !was.includes(v)).map((v) => ({ k: 'add' as const, v })),
    ...was.filter((v) => !now.includes(v)).map((v) => ({ k: 'del' as const, v })),
  ];
  out.push(...vals.slice(0, max));
  if (vals.length > max) out.push({ k: 'more', n: vals.length - max });
  return out;
}

/** The fully qualified name of a relative host: the apex is the zone itself. */
export const fullName = (host: string, zone: string) => (host === '@' || host === '' ? zone : zone ? `${host}.${zone}` : host);

/** Tabs of the Kamorion activity, by kind of event. */
export type ActivityKind = '' | 'change' | 'transfer' | 'drift' | 'refused';

const WRITES: ChangeOp[] = ['create', 'update', 'delete'];
const MOVES: ChangeOp[] = ['adopt', 'transfer'];

/** Whether an entry belongs to a tab; tabs overlap only through "everything". */
export function inKind(e: AuditEntry, kind: ActivityKind): boolean {
  if (kind === 'refused') return e.decision !== 'allow';
  if (kind === 'drift') return isDrift(e);
  if (kind === '' || e.decision !== 'allow') return kind === '';
  const ops = (e.changes ?? []).map((c) => c.op);
  if (kind === 'transfer') return ops.some((o) => MOVES.includes(o)) || (!ops.length && /adopt|transfer/.test(e.action));
  return ops.some((o) => WRITES.includes(o)) && !ops.some((o) => MOVES.includes(o));
}

/** The tab an older link lands on: its decision filter becomes the nearest kind. */
export const kindFromDecision = (d: string): ActivityKind => (d === 'deny' || d === 'error' ? 'refused' : d === 'allow' ? 'change' : '');
