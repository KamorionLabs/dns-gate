<script lang="ts">
  import { mapLimit } from '../../lib/limit';
  import { api } from '../../lib/api';
  import type { Me, TeamDetail, TeamList, Transfer } from '../../lib/types';
  import { teamHref, transfersHref, zoneHref } from '../../lib/router.svelte';
  import { concreteTeams, teamOrigin } from '../../lib/teams';
  import { describePermissions } from '../../lib/permissions';
  import { memberLabel } from '../../lib/audience';
  import { inbox } from '../../lib/inbox.svelte';
  import TeamKindBadge from '../teams/TeamKindBadge.svelte';
  import TransferItem from '../teams/TransferItem.svelte';
  import Icon from '../Icon.svelte';
  import { num, t } from '../../lib/i18n';

  // Kamorion layout of the teams page: one card per team, then the transfers waiting for a decision.
  let { list, me, error }: { list: TeamList | null; me: Me | null; error: string | null } = $props();

  // Zones, rights and members of each team; null when the team could not be read.
  let details = $state<Record<string, TeamDetail | null>>({});
  let pending = $state<Transfer[] | null>(null);

  $effect(() => {
    void inbox.load();
    void inbox.loadMode();
    api
      .transfers({ status: 'proposed', limit: 100 })
      .then((p) => (pending = [...p.transfers.filter((x) => x.can_decide), ...p.transfers.filter((x) => !x.can_decide)]))
      .catch(() => (pending = []));
  });

  $effect(() => {
    // A few at a time: an instance can have dozens of teams.
    void mapLimit(concreteTeams(list?.teams ?? []), 4, (tm) =>
      api.team(tm.name).then((d) => (details[tm.name] = d)).catch(() => (details[tm.name] = null)),
    );
  });

  // The caller's teams first, then by record sets owned.
  const cards = $derived(
    concreteTeams(list?.teams ?? []).sort((a, b) => Number(!!me?.teams.includes(b.name)) - Number(!!me?.teams.includes(a.name)) || b.rrsets - a.rrsets),
  );

  // Same colour per team as on the home page: teams owning record sets, by descending count.
  const ranked = $derived((list?.teams ?? []).filter((tm) => tm.rrsets > 0).sort((a, b) => b.rrsets - a.rrsets).map((tm) => tm.name));
  const colors = ['var(--k-team-1)', 'var(--k-team-2)', 'var(--k-team-3)', 'var(--k-team-4)'];
  const color = (name: string) => colors[ranked.indexOf(name)] ?? 'var(--ink-4)';

  const SHOWN = 5;
</script>

<header class="head">
  <p class="eyebrow">{t('Teams')}</p>
  <h1>{t('Who manages what')}</h1>
  <p class="lead">
    {t('Every record set belongs to a team, and only its members can change it. Handing record sets to another team does not change the DNS answer.')}
    {#if list && !list.strict}{t('The policy has no teams block yet: the teams it names are declared on their own.')}{/if}
  </p>
</header>

{#if error}
  <div class="empty"><strong>{t('Teams could not be loaded')}</strong>{error}</div>
{:else if !list}
  <div class="skeleton bar"></div>
{:else}
  <div class="grid">
    {#each cards as tm (tm.kind + tm.name)}
      {@const mine = !!me?.teams.includes(tm.name)}
      {@const d = details[tm.name]}
      {@const can = d?.permissions ? describePermissions(d.permissions) : []}
      {@const members = d?.members ?? tm.members}
      {@const zones = [...(d?.owned ?? [])].filter((z) => z.rrsets > 0).sort((a, b) => b.rrsets - a.rrsets)}
      {@const max = Math.max(1, ...zones.map((z) => z.rrsets))}
      <section class="card team" class:mine>
        <div class="top">
          <div class="ident">
            <h2><a class="mono" href={teamHref(tm.name)} aria-label={t('Open team {name}', { name: tm.name })}>{tm.name}</a></h2>
            <p class="sub">
              {teamOrigin(tm)}{#if mine} · <strong class="yours">{me?.default_team === tm.name ? t('Your default team') : t('Your team')}</strong>{/if}
            </p>
          </div>
          <TeamKindBadge kind={tm.kind} />
          <span class="chev" aria-hidden="true">›</span>
        </div>
        {#if tm.description}<p class="desc">{tm.description}</p>{/if}
        {#if tm.warning}<p class="warn"><Icon name="alert" size={13} />{tm.warning}</p>{/if}

        <p class="big"><b class="num">{num(tm.rrsets)}</b>{tm.rrsets === 1 ? t('record set') : t('record sets')}</p>

        <div>
          <p class="sec">{t('What the team can do')}</p>
          {#if can.length}
            <ul class="can">{#each can as line (line)}<li>{line}</li>{/each}</ul>
          {:else if tm.roles.length}
            <p class="chips">{#each tm.roles as r (r)}<span class="chip mono">{r}</span>{/each}</p>
            {#if d !== undefined}<p class="hint">{t("What each role allows per zone is shown to the team's members and to policy readers.")}</p>{/if}
          {:else}
            <p class="hint">{t('No binding or API key names this team: its members get no role from it.')}</p>
          {/if}
        </div>

        <div>
          <p class="sec">{t('Members')}</p>
          {#if members && (members.groups?.length || members.subjects?.length)}
            <p class="chips">
              {#each members.groups ?? [] as g (g)}<span class="chip" title={t('Groups')}><i style:background={color(tm.name)}><Icon name="team" size={11} /></i><span class="mono">{g}</span></span>{/each}
              {#each members.subjects ?? [] as m, i (i)}<span class="chip" title={t('Identities')}><i style:background={color(tm.name)}><Icon name="human" size={11} /></i>{memberLabel(m)}</span>{/each}
            </p>
          {:else if members}
            <p class="hint">{t('The team declares no member.')}</p>
          {:else if tm.kind === 'declared'}
            <p class="hint">{t('Members are shown to policy readers.')}</p>
          {:else}
            <p class="hint">{tm.kind === 'store' ? t('Nobody: no binding, API key or declaration names this team.') : t('Members come from the bindings and claims that name the team.')}</p>
          {/if}
        </div>

        <div>
          <p class="sec">{t('Record sets of the team, by zone')}</p>
          {#if d === undefined}
            <div class="skeleton line"></div>
          {:else if d === null}
            <p class="hint">{t('The zones of the team could not be read.')}</p>
          {:else if zones.length}
            <ul class="bars">
              {#each zones as z (z.zone)}
                <li>
                  <a class="mono" href={zoneHref(z.zone, { owner: tm.name, status: 'all' })}>{z.zone}</a>
                  <span class="track"><i style:width="{(100 * z.rrsets) / max}%" style:background={color(tm.name)}></i></span>
                  <span class="num n">{num(z.rrsets)}</span>
                </li>
              {/each}
            </ul>
          {:else}
            <p class="hint">{t('The team owns no record set in the zones you can read.')}</p>
          {/if}
        </div>
      </section>
    {/each}
  </div>

  <section class="card transfers">
    <div class="top">
      <div class="ident">
        <h2>{t('Transfers')}</h2>
        {#if inbox.count}<p class="sub">{t(inbox.count === 1 ? '{n} transfer waiting for your decision' : '{n} transfers waiting for your decision', { n: inbox.count })}</p>{/if}
      </div>
      <span class="links">
        <a href={transfersHref()}>{t('Waiting for approval')}</a>
        <a href={transfersHref({ status: 'all' })}>{t('All transfers')}</a>
      </span>
    </div>
    {#if !pending}
      <div class="skeleton line"></div>
    {:else if pending.length === 0}
      <p class="hint">{t('No transfer is waiting for approval. Ask for one from a zone: select record sets of a team, then Transfer.')}</p>
    {:else}
      <ol class="tlist">{#each pending.slice(0, SHOWN) as tr (tr.id)}<TransferItem t={tr} {me} />{/each}</ol>
      {#if pending.length > SHOWN}<p class="more"><a href={transfersHref()}>{t('+{n} more', { n: pending.length - SHOWN })}</a></p>{/if}
    {/if}
  </section>
{/if}

<style>
  .head {
    margin-bottom: var(--s6);
  }
  .eyebrow {
    margin: 0 0 var(--s1);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--accent, var(--seal-ink));
  }
  h1 {
    margin: 0;
    font-size: var(--t-h1);
    color: var(--seal-ink);
  }
  .lead {
    margin: var(--s2) 0 0;
    max-width: 80ch;
    color: var(--ink-3);
  }
  .bar {
    height: 200px;
  }
  .card {
    background: var(--sheet);
    border: 1px solid var(--rule);
    border-radius: var(--r-lg);
    box-shadow: var(--lift);
    padding: var(--s5) var(--s6);
    display: flex;
    flex-direction: column;
    gap: var(--s4);
    min-width: 0;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--s5);
    margin-bottom: var(--s5);
  }
  @media (max-width: 960px) {
    .grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
  .team.mine {
    border-color: var(--accent, var(--seal-ink));
    box-shadow: var(--lift), 0 0 0 1px var(--accent, var(--seal-ink));
  }
  .top {
    display: flex;
    align-items: flex-start;
    gap: var(--s3);
  }
  .ident {
    flex: 1;
    min-width: 0;
  }
  h2 {
    margin: 0;
    font-size: var(--t-lead);
    color: var(--seal-ink);
  }
  h2 a {
    color: inherit;
    text-decoration: none;
  }
  h2 a:hover {
    color: var(--accent, var(--seal-ink));
  }
  .chev {
    color: var(--ink-4);
    font-size: 20px;
    line-height: 1;
  }
  .sub,
  .hint {
    margin: 2px 0 0;
    font-size: 12px;
    color: var(--ink-3);
  }
  .yours {
    color: var(--accent, var(--seal-ink));
    font-weight: 600;
  }
  .desc {
    margin: 0;
    color: var(--ink-2);
  }
  .warn {
    margin: 0;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--brass);
    font-size: 12px;
  }
  .big {
    margin: 0;
    color: var(--ink-3);
    font-size: 13px;
  }
  .big b {
    font-size: 34px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--ink);
    margin-right: var(--s2);
  }
  .sec {
    margin: 0 0 var(--s2);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--ink-3);
  }
  .can {
    margin: 0;
    padding: var(--s3) var(--s4) var(--s3) var(--s6);
    background: var(--well);
    border-radius: var(--r-md);
    color: var(--ink-2);
    font-size: 13px;
    display: grid;
    gap: 2px;
  }
  .chips {
    margin: 0;
    display: flex;
    flex-wrap: wrap;
    gap: var(--s2);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 100%;
    padding: 3px 10px 3px 3px;
    border-radius: 999px;
    background: var(--well);
    font-size: 12.5px;
    color: var(--ink-2);
    overflow-wrap: anywhere;
  }
  .chips .chip.mono {
    padding: 3px 10px;
  }
  .chip i {
    display: inline-grid;
    place-items: center;
    flex: none;
    width: 20px;
    height: 20px;
    border-radius: 50%;
    color: #fff;
  }
  .bars {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: 7px;
  }
  .bars li {
    display: grid;
    grid-template-columns: minmax(0, 150px) 1fr 40px;
    gap: var(--s3);
    align-items: center;
    font-size: 12.5px;
  }
  .bars a {
    color: var(--ink);
    text-decoration: none;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .bars a:hover {
    color: var(--accent, var(--seal-ink));
  }
  .track {
    height: 6px;
    border-radius: 999px;
    background: var(--well);
    overflow: hidden;
  }
  .track i {
    display: block;
    height: 100%;
    border-radius: 999px;
  }
  .n {
    text-align: right;
    color: var(--ink-3);
  }
  .line {
    height: 40px;
  }
  .links {
    display: inline-flex;
    gap: var(--s4);
    font-size: 12px;
  }
  .links a,
  .more a {
    color: var(--ink-3);
  }
  .tlist {
    list-style: none;
    margin: 0;
    padding: 0;
    border-top: 1px solid var(--rule);
  }
  .more {
    margin: 0;
    font-size: 12px;
  }
</style>
