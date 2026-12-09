// Teams, record set ownership and transfers: what the console tells about
// who owns a record set, which team a write is made for, and who may move
// record sets between teams. The gate stays the authority and checks
// everything again.
import type { Me, RRset, RRsetRef, TeamInfo, TeamKind, Tombstone, Transfer, TransferStatus } from './types';
import type { StagedChange } from './staging';
import { canChange, WRITE } from './rights';
import { ruleCovers } from './folders';
import { locale, t as tr } from './i18n';

export const OWNERSHIP_APPROVE = 'dns.ownership.approve';

export const teamKindLabel: Record<TeamKind, string> = {
  declared: 'Declared',
  auto: 'Not declared',
  family: 'Derived',
  claim: 'From a claim',
  store: 'Store only',
};

export const teamKindHelp: Record<TeamKind, string> = {
  declared: 'Declared in the teams block of the policy, with its members.',
  auto: 'Named by a binding or a virtual key but not declared: the gate declares it on its own until the policy has a teams block.',
  family: 'Derived from a claim of each identity (team_from): one team per value.',
  claim: 'Taken from the team claim of an issuer.',
  store: 'Owns record sets, but no binding, virtual key or declaration names it: nobody can change them until they are transferred or the team is renamed.',
};

/** Where a team comes from, in a few words. */
export function teamOrigin(t: TeamInfo): string {
  switch (t.kind) {
    case 'declared':
      return t.layer === 'managed' ? tr('Declared in the managed policy') : tr('Declared in the configuration file');
    case 'auto':
      return tr('Referenced by the policy, not declared');
    case 'family':
      return t.family ? tr('Derived from claim {claim}', { claim: t.family.claim }) : tr('Derived from a claim');
    case 'claim':
      return t.issuer ? tr('Team claim of issuer {issuer}', { issuer: t.issuer }) : tr('Team claim of an issuer');
    case 'store':
      return tr('Found in the ownership store only');
  }
}

/** Teams that can own record sets, by name (families and claims stand for many teams). */
export const concreteTeams = (teams: TeamInfo[]) => teams.filter((t) => t.kind !== 'claim' && !t.name.endsWith('*'));

/** Whether a rule of the user grants an action on the zone (unknown permissions: no). */
export function hasAction(me: Me | null, action: string, zone: string): boolean {
  return !!me?.permissions?.some((p) => p.actions.includes(action) && ruleCovers(p, zone));
}

const list = (items: string[]) => (items.length < 2 ? items.join('') : tr('{a} and {b}', { a: items.slice(0, -1).join(', '), b: items[items.length - 1]! }));

/** A date for sentences: "12 Nov, 14:05". */
export const dateText = (iso: string) =>
  new Intl.DateTimeFormat(locale() === 'fr' ? 'fr-FR' : 'en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }).format(new Date(iso));

/** The tombstone of a record set, if it was deleted recently and is still reserved. */
export function reservation(tombstones: Tombstone[] | undefined, host: string, type: string, now = Date.now()): Tombstone | undefined {
  return tombstones?.find((t) => t.host === host && t.type === type && new Date(t.expires_at).getTime() > now);
}

/** What a reservation means for the user, in one sentence. */
export function reservationText(me: Me | null, t: Tombstone): string {
  const vars = { team: t.team, date: dateText(t.expires_at) };
  if (me?.teams.includes(t.team)) return tr('Deleted recently: reserved for your team {team} until {date}.', vars);
  return tr('Deleted recently: reserved for team {team} until {date}. Only that team can create or adopt it again; others ask for a transfer.', vars);
}

export interface Ownership {
  /** Owned by (or reserved for) one of the user's teams. */
  mine: boolean;
  /** Who owns it and why the user can or cannot change it. */
  text: string;
}

/** Who owns a record set and what it means for the user. */
export function ownership(me: Me | null, zone: string, rr: RRset, unmanaged = false, tomb?: Tombstone): Ownership {
  if (unmanaged) return { mine: false, text: tr('This zone is not managed by the gate: nobody owns its record sets and the gate changes none of them.') };
  if (rr.status === 'foreign') {
    if (tomb) return { mine: !!me?.teams.includes(tomb.team), text: tr('Not managed by the gate.') + ' ' + reservationText(me, tomb) };
    return { mine: false, text: tr('Not managed by the gate: no team owns it until someone adopts it.') };
  }
  if (!rr.owner) return { mine: false, text: canChange(me, zone, rr, unmanaged).ok ? tr('Managed by the gate, without owner team.') : tr('Managed by the gate, without owner team: it cannot be changed here.') };
  const v = canChange(me, zone, rr, unmanaged);
  if (me?.teams.includes(rr.owner)) {
    return { mine: true, text: v.ok ? tr('Owned by your team {team}: you can change it.', { team: rr.owner }) : tr('Owned by your team {team}.', { team: rr.owner }) + ' ' + v.text };
  }
  const yours = me?.teams.length ? ' ' + tr('(your teams: {teams})', { teams: me.teams.join(', ') }) : '';
  return {
    mine: false,
    text: tr('Owned by team {team}: you are not a member{yours}, so only its members can change it. If it should belong to another team, request a transfer.', { team: rr.owner, yours }),
  };
}

export interface TeamChoice {
  /** The team sent with the plan and the apply; undefined: the default behaviour of the gate. */
  team?: string;
  /** Whether the user picks the team (several teams, only new record sets). */
  choose: boolean;
  options: string[];
  note: string;
}

/**
 * The team a set of staged changes is planned for. Record sets that change
 * decide it when they all belong to one of the user's teams; with only new
 * record sets, the user chooses (default team first); with record sets of
 * several teams, no team is sent and new ones go to the default team.
 */
export function planTeam(me: Me | null, staged: StagedChange[], chosen?: string, tombstones?: Tombstone[]): TeamChoice {
  const teams = me?.teams ?? [];
  const fallback = me?.default_team ?? teams[0];
  if (teams.length < 2) return { team: undefined, choose: false, options: teams, note: '' };
  const creates = staged.filter((c) => c.kind === 'create');
  const owners = [...new Set(staged.flatMap((c) => (c.kind !== 'create' && c.before?.owner && teams.includes(c.before.owner) ? [c.before.owner] : [])))];
  const reserved = [...new Set(creates.flatMap((c) => reservation(tombstones, c.host, c.type)?.team ?? []).filter((t) => teams.includes(t)))];
  const forced = [...new Set([...owners, ...reserved])];
  if (forced.length > 1) {
    return {
      team: undefined,
      choose: false,
      options: teams,
      note: creates.length
        ? tr('These changes touch record sets of your teams {teams}: they are made for all your teams, and new record sets go to your default team {team}.', { teams: list(forced), team: String(fallback) })
        : tr('These changes touch record sets of your teams {teams}: they are made for all your teams.', { teams: list(forced) }),
    };
  }
  if (forced.length === 1) {
    const t = forced[0]!;
    const note = owners.length
      ? creates.length
        ? 'Made for team {team}, the team of the record sets you change; new record sets go to it too.'
        : 'Made for team {team}, the team of the record sets you change.'
      : creates.length
        ? 'Made for team {team}, the team the deleted record set is reserved for; new record sets go to it too.'
        : 'Made for team {team}, the team the deleted record set is reserved for.';
    return { team: t, choose: false, options: teams, note: tr(note, { team: t }) };
  }
  const team = chosen && teams.includes(chosen) ? chosen : fallback;
  return { team, choose: true, options: teams, note: tr('New record sets will be owned by team {team}.', { team: String(team) }) };
}

export const isRequester = (t: Transfer, me: Me | null) => !!me && t.requester.subject === me.subject;

/**
 * Whether transfers need a second approver (TeamList.require_second_approver):
 * true, false, or undefined while unknown, for texts that hold in both modes.
 */
export type SecondApprover = boolean | undefined;

const approverWho = (second: SecondApprover) =>
  tr(
    second === true
      ? 'another person than the requester, under any identity,'
      : second === false
        ? 'someone, the requester included,'
        : 'someone (another person than the requester when the gate requires a second approver)',
  );

/** The approval rule of a transfer of record sets of team from ("": the owner team). */
export const transferRule = (from: string, second?: SecondApprover) =>
  from
    ? tr('{who} who, for every record set of the request, may write it through the roles of team {team} or holds {action} on it', { who: approverWho(second), team: from, action: OWNERSHIP_APPROVE })
    : tr('{who} who, for every record set of the request, may write it through the roles of the owner team or holds {action} on it', { who: approverWho(second), action: OWNERSHIP_APPROVE });

/** The approval rule of a team rename. */
export const renameRule = (second?: SecondApprover) =>
  tr('{who} holding policy.approve, and {action} on every record set of the team', { who: approverWho(second), action: OWNERSHIP_APPROVE });

const humansOnly = () => tr('Pipelines and API keys do not approve unless the gate allows machine approvers.');

/** Whether the requester may approve its own request at once ("Propose and apply"): no second approver, and rights it seems to hold. */
export function canSelfApply(me: Me | null, zone: string, from: string, second: SecondApprover): boolean {
  if (second !== false || !me || me.category !== 'human') return false;
  return me.teams.includes(from) || hasAction(me, OWNERSHIP_APPROVE, zone);
}

/** Why the user can or cannot approve a transfer. */
export function decisionRule(t: Transfer, me: Me | null, second?: SecondApprover): string {
  if (t.status === 'applying') {
    return t.kind === 'rename'
      ? tr('Approved: the gate renames the team in the background, zone by zone; it takes a few minutes.')
      : tr('Approved: the gate is applying it, and retries on its own while the zone is locked or the provider or store is unavailable.');
  }
  if (t.status !== 'proposed') return '';
  const machine = !!me && me.category !== 'human';
  const mine = isRequester(t, me);
  if (mine && t.can_decide) return tr('You requested it and may approve it yourself: the gate does not require a second approver. You can also withdraw it.');
  const vars = { team: t.from_team, action: OWNERSHIP_APPROVE };
  if (t.kind === 'rename') {
    if (t.can_decide)
      return second === true
        ? tr('You can approve it: you hold policy.approve and did not request it. The gate also checks that you hold {action} on every record set of team {team} when you approve.', vars)
        : tr('You can approve it: you hold policy.approve. The gate also checks that you hold {action} on every record set of team {team} when you approve.', vars);
    if (mine) return tr('You requested this rename: {rule} must approve it. You can withdraw it.', { rule: renameRule(second) });
    return tr('Approval needs {rule}.', { rule: renameRule(second) }) + (machine ? ' ' + humansOnly() : '');
  }
  if (t.can_decide) {
    return me?.teams.includes(t.from_team)
      ? tr('You can approve it: for every record set of the request, you may write it through team {team} or hold {action} on it.', vars)
      : tr('You can approve it as a holder of {action} on every record set of the request.', vars);
  }
  if (mine) return tr('You requested it: {rule} must approve it. You can withdraw it.', { rule: transferRule(t.from_team, second) });
  const rule = tr('Approval needs {rule}.', { rule: transferRule(t.from_team, second) });
  if (machine) return `${rule} ${humansOnly()}`;
  if (me?.teams.includes(t.from_team) || hasAction(me, OWNERSHIP_APPROVE, t.zone ?? '')) {
    const why =
      second === false
        ? tr('you lack that right on one of its record sets')
        : tr('you lack that right on one of its record sets, asked for it under another identity, or your sign-in does not tell the gate who you are');
    return `${rule} ${tr('You cannot approve it: {why}.', { why })}`;
  }
  return rule;
}

/**
 * What the user reads after an approval or a rejection the gate did not
 * complete. A transfer still applying is approved: the gate retries it.
 */
export function decisionOutcome(e: { reason: string; message: string }, returned?: Transfer): { retrying: boolean; text: string } {
  if (returned?.status === 'applying') {
    return { retrying: true, text: tr('Approved, not applied yet: {message}. The gate retries it on its own; nothing more to do.', { message: e.message }) };
  }
  if (e.reason === 'invalid' && /second approver/.test(e.message)) {
    return { retrying: false, text: tr('The gate requires a second approver: the request cannot be applied by the person who makes it. Ask for it without applying it.') };
  }
  if (returned?.status === 'failed') return { retrying: false, text: tr('Not applied: {error}. Nothing moved; ask for a new transfer if it is still needed.', { error: returned.error || e.message }) };
  switch (e.reason) {
    case 'expired':
      return { retrying: false, text: tr('This request expired before it was decided: ask for a new one.') };
    case 'precondition':
      return { retrying: false, text: tr('{message}: it was decided meanwhile.', { message: e.message }) };
    default:
      return { retrying: false, text: e.message };
  }
}

/** Whether the user may reject (or, as its requester, withdraw) a transfer. */
export const canReject = (t: Transfer, me: Me | null) => t.status === 'proposed' && (t.can_decide || isRequester(t, me));

export const transferStatusLabel: Record<TransferStatus, string> = {
  proposed: 'Waiting for approval',
  applying: 'Being applied',
  applied: 'Applied',
  rejected: 'Rejected',
  expired: 'Expired',
  failed: 'Failed',
};

/** A record set the user may add to a transfer selection: managed, owned, and of the team already selected. */
export const pickable = (rr: RRset, from?: string) => rr.status === 'managed' && !!rr.owner && (!from || rr.owner === from);

/** The owner team of a transfer selection, or why the selection cannot be transferred. */
export function selectionTeam(picked: RRsetRef[], rrsets: RRset[], tombstones: Tombstone[] = []): { from?: string; error?: string } {
  let from: string | undefined;
  for (const p of picked) {
    const tb = tombstones.find((t) => t.host === p.host && t.type === p.type);
    const found = rrsets.find((r) => r.host === p.host && r.type === p.type);
    // a name re-created outside the gate after its deletion: the reservation is what moves
    const rr = found?.status === 'foreign' && tb ? undefined : found;
    const name = `${p.host} ${p.type}`;
    if (rr && rr.status !== 'managed') {
      const error =
        rr.status === 'foreign'
          ? '{name} is not managed by the gate: adopt it instead.'
          : rr.status === 'pending'
            ? '{name} is pending: it must be settled before a transfer.'
            : '{name} is drifted: it must be settled before a transfer.';
      return { error: tr(error, { name }) };
    }
    const team = rr?.owner ?? tb?.team;
    if (!team) return { error: tr('{name} is not owned by a team.', { name }) };
    if (from && team !== from) return { error: tr('A transfer moves the record sets of one team: {name} belongs to {team}, not {from}.', { name, team, from }) };
    from = team;
  }
  return { from };
}

/** Whether the user may ask for a transfer in the zone, and of which team's record sets. */
export function transferAllowed(me: Me | null, zone: string, from?: string): { ok: boolean; text: string } {
  const approver = hasAction(me, OWNERSHIP_APPROVE, zone);
  if (!approver && !hasAction(me, WRITE, zone)) {
    return { ok: false, text: tr('Requesting a transfer needs {write} or {approve} on this zone.', { write: WRITE, approve: OWNERSHIP_APPROVE }) };
  }
  if (from && !approver && !me?.teams.includes(from)) {
    return { ok: true, text: tr('You are not a member of team {team}: the record sets can only move to one of your teams, through which you must be allowed to write them.', { team: from }) };
  }
  return { ok: true, text: '' };
}

/**
 * Teams the selection may move to: every team the policy names but the owner
 * (a team found only in the store has no member to act for it), or only the
 * user's teams when it is neither a member of the owner team nor an approver.
 */
export function transferTargets(me: Me | null, zone: string, from: string, teams: TeamInfo[]): string[] {
  const named = concreteTeams(teams).filter((t) => t.kind !== 'store').map((t) => t.name);
  const all = [...new Set([...named, ...(me?.teams ?? [])])].filter((t) => t !== from);
  const free = hasAction(me, OWNERSHIP_APPROVE, zone) || !!me?.teams.includes(from);
  return (free ? all : all.filter((t) => me?.teams.includes(t))).sort();
}
