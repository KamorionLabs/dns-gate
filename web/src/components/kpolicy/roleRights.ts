// What each role of the policy can and cannot do, in the sentences of
// describePermissions worded by rightsText. "Cannot" only lists what another
// role of the policy grants: nothing is invented.
import type { EffectivePolicy, Permission } from '../../lib/types';
import { rolesOf, rolePermissions } from '../../lib/access';
import { cannotLines, collapseZones, describeShown } from './rightsText';
import { folderMatch, hostMatch, zoneMatch } from '../../lib/glob';

/** Permissions split one action each, so two roles compare action by action. */
const atoms = (perms: Permission[]) => perms.flatMap((p) => p.actions.map((a) => ({ ...p, actions: [a] })));

/** One place, host and type a rule grants: a zone or a folder, never both. */
interface Single {
  action: string;
  zone?: string;
  folder?: string;
  host: string;
  type: string;
}

const glob = (s: string) => s.includes('*');

/** Every single right of a rule; an empty host or type list means all of them. */
export function singles(p: Permission): Single[] {
  const action = p.actions[0] ?? '';
  const places: { zone?: string; folder?: string }[] = [...p.zones.map((zone) => ({ zone })), ...(p.folders ?? []).map((folder) => ({ folder }))];
  const hosts = p.hosts.length ? p.hosts : ['**'];
  const types = p.types.length ? p.types : ['*'];
  return places.flatMap((pl) => hosts.flatMap((host) => types.map((type) => ({ action, ...pl, host, type }))));
}

// A label no real host or pattern holds: "*" in s stands for any label, so a
// pattern covers it only if it matches whatever that label is.
const ANY = '\u0000';

/** Whether host pattern h matches every host pattern s matches ("**" in s: only by "**" rules). */
function hostCovers(h: string, s: string): boolean {
  if (s.split('.').includes('**')) return false;
  return hostMatch(h, s.split('.').map((l) => (l === '*' ? ANY : l)).join('.'));
}

/**
 * Whether rule a grants the single right s. Conservative: a pattern in s is
 * covered only by the same pattern or a broader wildcard, so a role never
 * shows a right it does not have.
 */
function grantsSingle(a: Permission, s: Single): boolean {
  if (a.actions[0] !== s.action) return false;
  const place = a.zones.includes('*')
    ? true
    : s.zone !== undefined
      ? s.zone !== '*' && a.zones.some((z) => z === s.zone || (!glob(s.zone!) && zoneMatch(z, s.zone!)))
      : (a.folders ?? []).some((f) => f === s.folder || (!glob(s.folder!) && folderMatch(f, s.folder!)));
  const host =
    a.hosts.length === 0 || a.hosts.includes('**') || (s.host !== '**' && a.hosts.some((h) => h === s.host || hostCovers(h, s.host)));
  const type = a.types.length === 0 || a.types.includes('*') || (s.type !== '*' && a.types.some((t) => t.toUpperCase() === s.type.toUpperCase()));
  return place && host && type;
}

/** Whether a set of rules grants everything rule b grants, possibly through several rules. */
export function covers(rules: Permission[], b: Permission): boolean {
  return singles(b).every((s) => rules.some((a) => grantsSingle(a, s)));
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
  const managed = p.base.zones ?? [];
  const names = Object.keys(roles).sort((a, b) => a.localeCompare(b));
  // Zones collapsed to "*" when they select every managed zone, so rights compare as they read.
  const perms = Object.fromEntries(names.map((n) => [n, atoms(rolePermissions(n, roles[n])).map((a) => collapseZones(a, managed))]));
  const universe = new Map<string, Permission>();
  for (const n of names) for (const a of perms[n]!) for (const s of describeShown([a], managed)) if (!universe.has(s)) universe.set(s, a);
  const grants = (n: string, a: Permission) => covers(perms[n]!, a);
  const rows = [...universe].map(([text, a]) => ({ text, by: names.map((n) => grants(n, a)) }));
  const lacks = (i: number) => [...universe].filter((_, k) => !rows[k]!.by[i]).map(([text, perm]) => ({ text, perm }));
  return {
    names,
    can: Object.fromEntries(names.map((n) => [n, describeShown(rolePermissions(n, roles[n]), managed)])),
    cannot: Object.fromEntries(names.map((n, i) => [n, cannotLines(perms[n]!, lacks(i), covers)])),
    rows,
  };
}
