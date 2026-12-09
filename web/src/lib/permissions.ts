// Plain sentences for the effective permissions of /api/v1/me.
import type { Permission } from './types';
import { t } from './i18n';

const recordVerbs: [string, string][] = [
  ['dns.read', 'read'],
  ['dns.record.write', 'write'],
  ['dns.record.adopt', 'adopt'],
];

const meta: Record<string, string> = {
  'policy.read': 'View the policy and simulate decisions',
  'policy.propose': 'Propose policy revisions',
  'policy.approve': 'Approve policy revisions',
};

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function list(items: string[]): string {
  if (items.length < 2) return items.join('');
  return t('{list} and {last}', { list: items.slice(0, -1).join(', '), last: items[items.length - 1]! });
}

function where(zones: string[], folders: string[] = []): string {
  if (zones.includes('*')) return t('every zone');
  const exact = zones.filter((z) => !/[*?]/.test(z));
  const globs = zones.filter((z) => /[*?]/.test(z));
  return list([
    ...exact,
    ...(globs.length ? [t('zones matching {globs}', { globs: globs.join(', ') })] : []),
    ...(folders.length ? [t(folders.length > 1 ? 'the zones in folders {folders}' : 'the zones in folder {folders}', { folders: folders.join(', ') })] : []),
  ]);
}

function what(p: Permission): string {
  const types = p.types.filter((t) => t !== '*');
  const hosts = p.hosts.filter((h) => h !== '**');
  const recs = types.length ? t('{types} records', { types: types.join(', ') }) : t('records');
  return hosts.length ? t('{records} matching {hosts}', { records: recs, hosts: hosts.join(', ') }) : recs;
}

/** One sentence per grant, deduplicated, record grants before policy grants. */
export function describePermissions(perms: Permission[]): string[] {
  const zone: string[] = [];
  const policy: string[] = [];
  for (const p of perms) {
    const scoped = p.hosts.length > 0 || p.types.some((t) => t !== '*');
    const verbs = recordVerbs.filter(([a]) => p.actions.includes(a)).map(([, v]) => v);
    const at = { where: where(p.zones ?? [], p.folders) };
    if (verbs.length === 1 && verbs[0] === 'read' && !scoped) zone.push(t('Read {where}', at));
    else if (verbs.length) zone.push(t('{verbs} {records} in {where}', { verbs: capital(list(verbs.map((v) => t(v)))), records: what(p), ...at }));
    else if (p.actions.includes('ui.read')) zone.push(t('Browse {where} in this console', at));
    if (p.actions.includes('dns.forward.write')) {
      const hosts = p.hosts.filter((h) => h !== '**');
      zone.push(hosts.length ? t('Write URL forwards matching {hosts} in {where}', { hosts: hosts.join(', '), ...at }) : t('Write URL forwards in {where}', at));
    }
    if (p.actions.includes('dns.zone.admin')) zone.push(t('Manage DNSSEC and zone settings of {where}', at));
    if (p.actions.includes('dns.zone.profile')) {
      const everywhere = p.zones.some((z) => /^\*+$/.test(z)) && p.hosts.length === 0 && p.types.length === 0;
      zone.push(
        everywhere
          ? t('Manage the zone profiles of the EuroDNS accounts')
          : t('Manage zone profiles: no effect, granted on {where} or on some records instead of every zone', at),
      );
    }
    if (p.actions.includes('domain.read')) zone.push(t('Read domain details of {where}', at));
    if (p.actions.includes('gate.apikey.manage')) zone.push(t('Manage the API keys of your teams for {where}', at));
    for (const a of p.actions) if (meta[a]) policy.push(t(meta[a]));
  }
  return [...new Set([...zone, ...policy])];
}
