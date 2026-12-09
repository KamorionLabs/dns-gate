// History of one record set: journal entries reduced to the changes of that
// host and type, so a bulk request (an adoption of dozens of records) shows
// only the line about this record.
import type { AuditEntry } from './types';

const sameHost = (a: string, b: string) => (a || '@') === (b || '@');

/**
 * Entries that changed the record set host/type, each keeping only its own
 * changes, newest first. Entries with no such change (reads, other records)
 * are dropped.
 */
export function recordHistory(entries: AuditEntry[], host: string, type: string): AuditEntry[] {
  const ty = type.toUpperCase();
  return entries
    .map((e) => ({ ...e, changes: (e.changes ?? []).filter((c) => sameHost(c.host, host) && c.type.toUpperCase() === ty) }))
    .filter((e) => e.changes.length > 0)
    .sort((a, b) => b.time.localeCompare(a.time));
}
