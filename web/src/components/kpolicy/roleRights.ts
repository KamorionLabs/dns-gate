// What each role of the policy can and cannot do, in the sentences of
// describePermissions. "Cannot" only lists what another role of the policy
// grants: nothing is invented.
import type { EffectivePolicy, Permission } from '../../lib/types';
import { rolesOf, rolePermissions } from '../../lib/access';
import { describePermissions } from '../../lib/permissions';
import { folderMatch, hostMatch, zoneMatch } from '../../lib/glob';

const all = (xs: string[], wildcard: string) => xs.length === 0 || xs.includes(wildcard);

/** Permissions split one action each, so two roles compare action by action. */
const atoms = (perms: Permission[]) => perms.flatMap((p) => p.actions.map((a) => ({ ...p, actions: [a] })));

/**
 * Whether atom a grants everything atom b grants. Conservative: a rule only
 * covers what its own zones, folders, hosts and types match, never a union of rules.
 */
export function covers(a: Permission, b: Permission): boolean {
  if (a.actions[0] !== b.actions[0]) return false;
  const zones =
    a.zones.includes('*') ||
    (!b.zones.includes('*') &&
      b.zones.every((z) => a.zones.some((x) => x === z || zoneMatch(x, z))) &&
      (b.folders ?? []).every((f) => (a.folders ?? []).some((x) => x === f || folderMatch(x, f))));
  const hosts = all(a.hosts, '**') || (!all(b.hosts, '**') && b.hosts.every((h) => a.hosts.some((x) => x === h || hostMatch(x, h))));
  const types = all(a.types, '*') || (!all(b.types, '*') && b.types.every((t) => a.types.includes(t)));
  return zones && hosts && types;
}

export interface RoleRights {
  /** Role names, sorted. */
  names: string[];
  /** Plain sentences of what the role grants. */
  can: Record<string, string[]>;
  /** What other roles grant and this one does not. */
  cannot: Record<string, string[]>;
  /** Every right some role grants, with whether each role (in names order) grants it. */
  rows: { text: string; by: boolean[] }[];
}

export function roleRights(p: EffectivePolicy): RoleRights {
  const roles = rolesOf(p);
  const names = Object.keys(roles).sort((a, b) => a.localeCompare(b));
  const perms = Object.fromEntries(names.map((n) => [n, atoms(rolePermissions(n, roles[n]))]));
  const universe = new Map<string, Permission>();
  for (const n of names) for (const a of perms[n]!) for (const s of describePermissions([a])) if (!universe.has(s)) universe.set(s, a);
  const grants = (n: string, a: Permission) => perms[n]!.some((x) => covers(x, a));
  const rows = [...universe].map(([text, a]) => ({ text, by: names.map((n) => grants(n, a)) }));
  return {
    names,
    can: Object.fromEntries(names.map((n) => [n, describePermissions(rolePermissions(n, roles[n]))])),
    cannot: Object.fromEntries(names.map((n, i) => [n, rows.filter((r) => !r.by[i]).map((r) => r.text)])),
    rows,
  };
}
