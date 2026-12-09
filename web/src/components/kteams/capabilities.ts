// What a team can and cannot do, one row per action of the gate, from the
// rules of its roles. Coverage goes through the policy page's helpers, so a
// team never shows a right its rules do not grant.
import type { Permission } from '../../lib/types';
import { covers } from '../kpolicy/roleRights';
import { t } from '../../lib/i18n';

export interface ZoneRef {
  zone: string;
  folder?: string;
}

export interface Capability {
  action: string;
  label: string;
  yes: boolean;
  /** Zones the right applies to, short; absent for policy rights. */
  where?: string;
  /** Record types and names when the right does not cover whole zones. */
  scope?: string;
}

const ACTIONS: [string, string][] = [
  ['dns.read', 'Read records'],
  ['dns.record.write', 'Write records'],
  ['dns.record.adopt', 'Adopt records'],
  ['dns.forward.write', 'Write URL forwards'],
  ['dns.zone.admin', 'Manage DNSSEC and zone settings'],
  ['dns.ownership.approve', 'Approve transfers between teams'],
  ['ui.read', 'Browse zones in this console'],
  ['policy.read', 'Read the policy'],
  ['policy.propose', 'Propose policy revisions'],
  ['policy.approve', 'Approve policy revisions'],
];

const MAX = 3;
const short = (items: string[]) => (items.length > MAX ? [...items.slice(0, MAX), t('+{n}', { n: items.length - MAX })] : items).join(', ');

const wild = (l: string) => l === '*' || l === '**';

/** A host pattern in words: "**" every name, "*.dev" names under dev; literal names stay as they are. */
export function hostWords(h: string): string {
  if (h === '**') return t('every name');
  if (h === '@') return t('the zone apex');
  const labels = h.split('.');
  // "*.**" alone needs two labels, so only "*" with it covers every name below the apex (see hostsWords).
  if (labels.every(wild)) return labels.length === 1 ? t('names one level below the apex') : h;
  const i = labels.findIndex((l) => !wild(l));
  if (i > 0 && !labels.slice(i).some((l) => l.includes('*'))) return t('names under {suffix}', { suffix: labels.slice(i).join('.') });
  // "_*" or "_*.**": named by its first characters.
  const pre = /^([^*?]+)\*$/.exec(labels[0] ?? '');
  if (pre && labels.slice(1).every(wild)) return t('names starting with {prefix}', { prefix: pre[1]! });
  return h;
}

function hostsWords(hosts: string[]): string[] {
  const below = hosts.includes('*') && hosts.includes('*.**');
  const w = [...new Set(hosts.filter((h) => !below || (h !== '*' && h !== '*.**')).map(hostWords))];
  if (below) w.unshift(t('every name below the apex'));
  // Broader wildcards make the narrower ones redundant.
  if (w.includes(t('every name'))) return [t('every name')];
  return w;
}

export function capabilities(perms: Permission[], zones: ZoneRef[]): Capability[] {
  return ACTIONS.map(([action, label]) => {
    const rules = perms.filter((p) => p.actions.includes(action)).map((p) => ({ ...p, actions: [action] }));
    const cap: Capability = { action, label: t(label), yes: rules.length > 0 };
    if (!cap.yes || action.startsWith('policy.')) return cap;

    const whole = (z: Partial<Permission>): Permission => ({ role: '', zones: [], actions: [action], hosts: [], types: [], ...z });
    const at = (rs: Permission[], z: ZoneRef) => covers(rs, whole({ zones: [z.zone] })) || (!!z.folder && covers(rs, whole({ folders: [z.folder] })));
    // Where the action applies at all, whatever the names and types.
    const places = rules.map((r) => ({ ...r, hosts: [], types: [] }));
    const hit = zones.filter((z) => at(places, z));
    let full: boolean;
    if (hit.length) {
      cap.where = hit.length === zones.length ? t('every zone') : hit.length <= MAX ? hit.map((z) => z.zone).join(', ') : t('{n} zones of {total}', { n: hit.length, total: zones.length });
      full = hit.every((z) => at(rules, z));
    } else {
      // No known zone matched (zones unreadable, or rules on other zones): the rules' own places.
      const zs = [...new Set(rules.flatMap((r) => r.zones))];
      const fs = [...new Set(rules.flatMap((r) => r.folders ?? []))];
      cap.where = zs.includes('*') ? t('every zone') : short([...zs, ...fs.map((name) => t('folder {name}', { name }))]);
      full = covers(rules, whole({ zones: zs, folders: fs }));
    }
    if (!full) {
      // shortcut: the union of the scoped rules' types and names, not each rule's pairing; enough for a summary line.
      const scoped = rules.filter((r) => r.hosts.length || r.types.some((x) => x !== '*'));
      const types = [...new Set(scoped.flatMap((r) => r.types.filter((x) => x !== '*').map((x) => x.toUpperCase())))];
      const hosts = hostsWords(scoped.flatMap((r) => r.hosts));
      cap.scope = [types.length ? short(types) : '', hosts.length ? short(hosts) : ''].filter(Boolean).join(' · ');
    }
    return cap;
  });
}
