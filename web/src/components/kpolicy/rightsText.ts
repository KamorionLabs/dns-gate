// Plain words for the rights of the Kamorion policy screen: a zone list that
// selects every managed zone reads "every zone", host patterns read as words,
// and what a role cannot do is said as the rest of what it partly can.
import type { Permission } from '../../lib/types';
import { describePermissions } from '../../lib/permissions';
import { zoneMatch } from '../../lib/glob';
import { t } from '../../lib/i18n';

/** The rule with zones "*" when its zones select every managed zone (its folders then add nothing). */
export function collapseZones(p: Permission, managed: string[]): Permission {
  if (p.zones.includes('*') || !managed.length || !managed.every((z) => p.zones.some((g) => zoneMatch(g, z)))) return p;
  const q = { ...p, zones: ['*'] };
  delete q.folders;
  return q;
}

/** "all": no host restriction; "below": every name but the root ("*" and "*.**"); "some": anything narrower. */
export function hostScope(hosts: string[]): 'all' | 'below' | 'some' {
  if (!hosts.length || hosts.includes('**')) return 'all';
  if (hosts.includes('*') && hosts.includes('*.**')) return hosts.includes('@') ? 'all' : 'below';
  return 'some';
}

/** Host patterns in words; empty when they select every name. */
export function hostWords(hosts: string[]): string[] {
  const scope = hostScope(hosts);
  if (scope === 'all') return [];
  if (scope === 'below') return [t('every name below the root')];
  return hosts.map((h) => (h === '@' ? t('the root') : h === '*' ? t('one-label names') : h));
}

/** The rule as the screen words it: zones collapsed, host patterns in words. */
export const shown = (p: Permission, managed: string[]): Permission => ({ ...collapseZones(p, managed), hosts: hostWords(p.hosts) });

/** Sentences of the rules, as the screen words them. */
export const describeShown = (perms: Permission[], managed: string[]) => describePermissions(perms.map((p) => shown(p, managed)));

const verbs: Record<string, string> = { 'dns.read': 'read', 'dns.record.write': 'write', 'dns.record.adopt': 'adopt' };
// Types named when a broader rule grants every type.
const COMMON = ['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'CAA'];
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** The rule reduced to one dimension: the others widened to everything. */
function only(p: Permission, keep: 'zones' | 'hosts' | 'types'): Permission {
  const q: Permission = { ...p, zones: keep === 'zones' ? p.zones : ['*'], hosts: keep === 'hosts' ? p.hosts : [], types: keep === 'types' ? p.types : [] };
  if (keep !== 'zones') delete q.folders;
  return q;
}

/**
 * What a role cannot do, from the rights of other roles it lacks (one action
 * each, with their sentence). When the role holds the same action somewhere,
 * the line names the rest (other zones, other types, other names) instead of
 * repeating the broader right it partly has.
 */
export function cannotLines(
  own: Permission[],
  missing: { text: string; perm: Permission }[],
  covers: (rules: Permission[], b: Permission) => boolean,
): string[] {
  const lines = new Map<string, string>();
  const types = new Map<string, { set: Set<string>; more: boolean }>();
  for (const { text, perm: u } of missing) {
    const action = u.actions[0] ?? '';
    const mine = own.filter((a) => a.actions[0] === action);
    if (!verbs[action] || !mine.length) {
      lines.set(text, text);
      continue;
    }
    const verb = capital(t(verbs[action]!));
    const ok = (k: 'zones' | 'hosts' | 'types') => covers(mine.map((a) => only(a, k)), only(u, k));
    let said = false;
    if (!ok('zones')) {
      const s = t('{verb} in the other zones', { verb });
      lines.set(s, s);
      said = true;
    }
    if (!ok('types')) {
      const all = !u.types.length || u.types.includes('*');
      const lack = (all ? COMMON : u.types).filter((ty) => !covers(mine.map((a) => only(a, 'types')), { ...only(u, 'types'), types: [ty] }));
      const k = 'types:' + action;
      const cur = types.get(k) ?? { set: new Set<string>(), more: false };
      lack.forEach((ty) => cur.set.add(ty.toUpperCase()));
      cur.more ||= all;
      types.set(k, cur);
      lines.set(k, k);
      said = true;
    }
    if (!ok('hosts')) {
      const below = hostScope(mine.flatMap((a) => a.hosts)) === 'below';
      const s = below ? t('{verb} at the root', { verb }) : t('{verb} outside these names', { verb });
      lines.set(s, s);
      said = true;
    }
    // Each dimension is covered, only not together: the right itself is the clearest line.
    if (!said) lines.set(text, text);
  }
  return [...lines.values()].map((k) => {
    const ty = types.get(k);
    if (!ty) return k;
    const verb = capital(t(verbs[k.slice('types:'.length)]!));
    const rank = (x: string) => (COMMON.includes(x) ? COMMON.indexOf(x) : COMMON.length);
    const sorted = [...ty.set].sort((x, y) => rank(x) - rank(y) || x.localeCompare(y));
    const list = sorted.length ? [...sorted, ...(ty.more ? ['…'] : [])].join(', ') : '';
    return list ? t('{verb} other record types ({types})', { verb, types: list }) : t('{verb} other record types', { verb });
  });
}
