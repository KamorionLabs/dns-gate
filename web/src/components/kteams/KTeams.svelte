<script lang="ts">
  import { mapLimit } from '../../lib/limit';
  import { api } from '../../lib/api';
  import type { Me, TeamDetail, TeamList, Transfer, ZoneSummary } from '../../lib/types';
  import { teamHref, transfersHref, zoneHref } from '../../lib/router.svelte';
  import { concreteTeams } from '../../lib/teams';
  import { teamLabel } from '../../lib/teamLabel';
  import { capabilities } from './capabilities';
  import { memberLabel } from '../../lib/audience';
  import { inbox } from '../../lib/inbox.svelte';
  import TransferItem from '../teams/TransferItem.svelte';
  import Icon from '../Icon.svelte';
  import { num, t } from '../../lib/i18n';

  // Kamorion layout of the teams page: one card per team, then the transfers waiting for a decision.
  let { list, me, error }: { list: TeamList | null; me: Me | null; error: string | null } = $props();

  // Zones, rights and members of each team; null when the team could not be read.
  let details = $state<Record<string, TeamDetail | null>>({});
  let pending = $state<Transfer[] | null>(null);
  // Managed zones, for the zone totals and for "every zone"; empty when they could not be read.
  let zoneList = $state<ZoneSummary[]>([]);

  $effect(() => {
    void inbox.load();
    void inbox.loadMode();
    api
      .transfers({ status: 'proposed', limit: 100 })
      .then((p) => (pending = [...p.transfers.filter((x) => x.can_decide), ...p.transfers.filter((x) => !x.can_decide)]))
      .catch(() => (pending = []));
    api
      .zones()
      .then((zs) => (zoneList = zs.filter((z) => !z.unmanaged)))
      .catch(() => (zoneList = []));
  });
  const totals = $derived(new Map(zoneList.map((z) => [z.zone, z.rrsets])));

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
  // Zones shown before the rest folds.
  const ZONES_SHOWN = 4;

  // Avatar colours of the mockup; a stable hash keeps each member on one colour.
  const AVATARS = ['#2a55d4', '#5b3cc4', '#14804a', '#b4541a', '#5b6375'];
  const avatar = (s: string) => AVATARS[[...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 0) % AVATARS.length];
  const initials = (s: string) =>
    s.split(/[^\p{L}\p{N}]+/u).filter(Boolean).slice(0, 2).map((w) => w[0]).join('').toUpperCase() || '?';
  // IAM role ARNs are long: their last path segment names them.
  const short = (s: string) => s.replace(/arn:aws[^\s,]*\//g, '');
  const logo = `${import.meta.env.BASE_URL}kamorion-logo.png`;

  // The description without the part teamLabel already shows as the title.
  function rest(tm: { name: string; description?: string }): string | undefined {
    const d = tm.description;
    const i = d?.indexOf(':') ?? -1;
    return i >= 0 && d!.slice(0, i).trim() === teamLabel(tm) ? d!.slice(i + 1).trim() || undefined : d;
  }
</script>

{#snippet bars(list: { zone: string; rrsets: number }[], team: string)}
  <ul class="bars">
    {#each list as z (z.zone)}
      {@const total = totals.get(z.zone)}
      <li>
        <a href={zoneHref(z.zone, { owner: team, status: 'all' })}>{z.zone}</a>
        <span class="track"><i style:width="{total ? Math.min(100, (100 * z.rrsets) / total) : 0}%" style:background={color(team)}></i></span>
        <span class="num n">{num(z.rrsets)}{#if total}<span class="of">{` / ${num(total)}`}</span>{/if}</span>
      </li>
    {/each}
  </ul>
{/snippet}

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
      {@const caps = d?.permissions?.length ? capabilities(d.permissions, zoneList) : []}
      {@const granted = caps.filter((c) => c.yes).length}
      {@const members = d?.members ?? tm.members}
      {@const zones = [...(d?.owned ?? [])].filter((z) => z.rrsets > 0).sort((a, b) => b.rrsets - a.rrsets)}
      {@const desc = rest(tm)}
      <section class="card team" class:mine>
        <div class="thead">
          <span class="tlogo" aria-hidden="true">{#if tm.name === 'kamorion'}<img src={logo} alt="" />{:else}{initials(tm.name)}{/if}</span>
          <div class="ident">
            <h2><a href={teamHref(tm.name)} aria-label={t('Open team {name}', { name: tm.name })}>{teamLabel(tm)}</a></h2>
            <p class="id mono">{t('team {name}', { name: tm.name })}{#if mine}{t(' · yours')}{/if}</p>
          </div>
        </div>
        {#if desc}<p class="desc">{desc}</p>{/if}
        {#if tm.warning}<p class="warn"><Icon name="alert" size={13} />{tm.warning}</p>{/if}

        <p class="big"><b class="num">{num(tm.rrsets)}</b>{tm.rrsets === 1 ? t('record set') : t('record sets')}</p>

        {#if caps.length}
          <details class="fold caps">
            <summary class="sec">
              <span>{t('What the team can do')} · {t(granted === 1 ? '{n} right of {total}' : '{n} rights of {total}', { n: granted, total: caps.length })}</span>
              <Icon name="chevron" size={12} />
            </summary>
            <table class="rights">
              <tbody>
                {#each caps as c (c.action)}
                  <tr class:no={!c.yes}>
                    <td class="mk">
                      {#if c.yes}<span class="rk y" title={t('Can')}><Icon name="check" size={12} /></span>{:else}<span class="rk n" title={t('Cannot')}><Icon name="x" size={12} /></span>{/if}
                    </td>
                    <td>
                      {c.label}
                      {#if c.where || c.scope}<small>{[c.where, c.scope].filter(Boolean).join(' · ')}</small>{/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </details>
        {:else}
        <div>
          <p class="sec">{t('What the team can do')}</p>
          {#if tm.roles.length}
            <p class="chips">{#each tm.roles as r (r)}<span class="chip mono">{r}</span>{/each}</p>
            {#if d !== undefined}<p class="hint">{t("What each role allows per zone is shown to the team's members and to policy readers.")}</p>{/if}
          {:else}
            <p class="hint">{t('No binding or API key names this team: its members get no role from it.')}</p>
          {/if}
        </div>
        {/if}

        <div>
          <p class="sec">{t('Members')}</p>
          {#if members && (members.groups?.length || members.subjects?.length)}
            <p class="people">
              {#each [...(members.groups ?? []), ...(members.subjects ?? []).map(memberLabel)] as m, i (i)}
                <span class="person" title={m}><i style:background={avatar(m)}>{initials(short(m))}</i><span>{short(m)}</span></span>
              {/each}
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
          <p class="sec">{t('Its record sets, by zone')}</p>
          <p class="hint expl">{t('Number of record sets the team owns in each zone, out of the zone total.')}</p>
          {#if d === undefined}
            <div class="skeleton line"></div>
          {:else if d === null}
            <p class="hint">{t('The zones of the team could not be read.')}</p>
          {:else if zones.length}
            {@render bars(zones.slice(0, ZONES_SHOWN), tm.name)}
            {#if zones.length > ZONES_SHOWN}
              <details class="fold more-zones">
                <summary>
                  <span class="closed">{t(zones.length - ZONES_SHOWN === 1 ? 'Show the other zone' : 'Show the {n} other zones', { n: zones.length - ZONES_SHOWN })}</span>
                  <span class="opened">{t('Hide the other zones')}</span>
                  <Icon name="chevron" size={12} />
                </summary>
                {@render bars(zones.slice(ZONES_SHOWN), tm.name)}
              </details>
            {/if}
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
    margin-bottom: 26px;
  }
  .eyebrow {
    margin: 0 0 6px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--accent, var(--seal-ink));
  }
  h1 {
    margin: 0;
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.025em;
    color: var(--seal-ink);
  }
  .lead {
    margin: 6px 0 0;
    max-width: 760px;
    font-size: 14.5px;
    color: var(--ink-3);
  }
  .bar {
    height: 200px;
  }
  .card {
    background: var(--sheet);
    border-radius: 16px;
    box-shadow: var(--lift);
    padding: 24px;
    display: flex;
    flex-direction: column;
    gap: 18px;
    min-width: 0;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 20px;
    margin-bottom: 24px;
  }
  @media (max-width: 1000px) {
    .grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
  .team.mine {
    box-shadow: var(--lift), 0 0 0 2px var(--accent, var(--seal-ink));
  }
  .thead {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  .tlogo {
    flex: none;
    width: 46px;
    height: 46px;
    border-radius: 14px;
    display: grid;
    place-items: center;
    background: var(--well);
    color: var(--seal-ink);
    font-weight: 700;
    font-size: 15px;
  }
  .tlogo img {
    width: 28px;
    height: 28px;
    object-fit: contain;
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
    font-size: 18px;
    color: var(--seal-ink);
  }
  h2 a {
    color: inherit;
    text-decoration: none;
  }
  h2 a:hover {
    color: var(--accent, var(--seal-ink));
  }
  .id {
    margin: 0;
    font-size: 12px;
    color: var(--ink-3);
  }
  .sub,
  .hint {
    margin: 2px 0 0;
    font-size: 12px;
    color: var(--ink-3);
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
    font-weight: 500;
    line-height: 1;
  }
  .big b {
    font-size: 36px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--ink);
    margin-right: var(--s2);
  }
  .sec {
    margin: 0 0 8px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--ink-3);
  }
  .fold > summary {
    display: flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    list-style: none;
  }
  .fold > summary::-webkit-details-marker {
    display: none;
  }
  .fold > summary :global(svg) {
    flex: none;
    transform: rotate(-90deg);
    transition: transform 0.15s;
  }
  .fold[open] > summary :global(svg) {
    transform: none;
  }
  .fold > summary:focus-visible {
    outline: 2px solid var(--accent, var(--seal-ink));
    outline-offset: 2px;
    border-radius: 6px;
  }
  .caps > summary {
    margin: 0;
  }
  .caps > summary:hover {
    color: var(--ink-2);
  }
  .rights {
    width: 100%;
    margin-top: 10px;
    border-collapse: collapse;
    background: var(--well);
    border-radius: 12px;
    overflow: hidden;
    font-size: 13px;
    color: var(--ink-2);
  }
  .rights td {
    padding: 6px 12px 6px 0;
    vertical-align: top;
  }
  .rights tr + tr td {
    border-top: 1px solid var(--rule-soft);
  }
  .rights td.mk {
    width: 1%;
    padding-left: 12px;
  }
  .rights tr.no {
    color: var(--ink-3);
  }
  .rights small {
    display: block;
    font-size: 12px;
    color: var(--ink-3);
    overflow-wrap: anywhere;
  }
  .rk {
    display: inline-grid;
    place-items: center;
    width: 18px;
    height: 18px;
    border-radius: 50%;
  }
  .rk.y {
    color: var(--accent, var(--seal-ink));
    background: color-mix(in srgb, var(--accent, var(--seal-ink)) 14%, transparent);
  }
  .rk.n {
    color: var(--ink-4);
  }
  .expl {
    margin: -4px 0 10px;
  }
  .more-zones {
    margin-top: 7px;
  }
  .more-zones > summary {
    font-size: 12px;
    color: var(--ink-3);
    margin-bottom: 7px;
  }
  .more-zones > summary:hover {
    color: var(--accent, var(--seal-ink));
  }
  .more-zones[open] .closed,
  .more-zones:not([open]) .opened {
    display: none;
  }
  .chips,
  .people {
    margin: 0;
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .chip {
    padding: 3px 10px;
    border-radius: 999px;
    background: var(--well);
    font-size: 12.5px;
    color: var(--ink-2);
    overflow-wrap: anywhere;
  }
  .person {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    max-width: 100%;
    padding: 4px 12px 4px 4px;
    border-radius: 999px;
    background: var(--well);
    font-size: 13px;
    color: var(--ink);
  }
  .person span {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .person i {
    flex: none;
    display: grid;
    place-items: center;
    width: 24px;
    height: 24px;
    border-radius: 50%;
    color: #fff;
    font-size: 10.5px;
    font-weight: 700;
    font-style: normal;
  }
  .bars {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .bars li {
    display: grid;
    grid-template-columns: 130px 1fr auto;
    gap: 10px;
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
    border-radius: 99px;
    background: var(--rule-soft);
    overflow: hidden;
  }
  .track i {
    display: block;
    height: 100%;
    border-radius: 99px;
  }
  .n {
    text-align: right;
    color: var(--ink);
    white-space: nowrap;
  }
  .of {
    color: var(--ink-3);
  }
  .line {
    height: 40px;
  }
  .transfers h2 {
    font-size: 16px;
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
    border-top: 1px solid var(--rule-soft);
  }
  .more {
    margin: 0;
    font-size: 12px;
  }
</style>
