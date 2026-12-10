<script lang="ts">
  import { mapLimit } from '../../lib/limit';
  import { api } from '../../lib/api';
  import type { Me, TeamDetail, TeamInfo, TeamList, ZoneSummary } from '../../lib/types';
  import { teamHref } from '../../lib/router.svelte';
  import { concreteTeams } from '../../lib/teams';
  import { teamBlurb, teamLabel } from '../../lib/teamLabel';
  import { capabilities } from './capabilities';
  import { memberLabel } from '../../lib/audience';
  import { memberChips } from '../../lib/members';
  import { policyState } from '../../lib/policy.svelte';
  import InfoTip from '../kzone/InfoTip.svelte';
  import TeamLogo from './TeamLogo.svelte';
  import TeamEditor from './TeamEditor.svelte';
  import Icon from '../Icon.svelte';
  import { t } from '../../lib/i18n';

  // Kamorion layout of the teams page: one card per team with what it may do and who is in it.
  // Transfers have their own page; record counts live on the zones.
  let { list, me, error }: { list: TeamList | null; me: Me | null; error: string | null } = $props();

  // Rights and members of each team; null when the team could not be read.
  let details = $state<Record<string, TeamDetail | null>>({});
  // Managed zones, for "every zone"; empty when they could not be read.
  let zoneList = $state<ZoneSummary[]>([]);

  $effect(() => {
    void policyState.load();
    api
      .zones()
      .then((zs) => (zoneList = zs.filter((z) => !z.unmanaged)))
      .catch(() => (zoneList = []));
  });

  $effect(() => {
    // A few at a time: an instance can have dozens of teams.
    void mapLimit(concreteTeams(list?.teams ?? []), 4, (tm) =>
      api.team(tm.name).then((d) => (details[tm.name] = d)).catch(() => (details[tm.name] = null)),
    );
  });

  // The caller's teams first, then by name.
  const cards = $derived(
    concreteTeams(list?.teams ?? []).sort((a, b) => Number(!!me?.teams.includes(b.name)) - Number(!!me?.teams.includes(a.name)) || teamLabel(a).localeCompare(teamLabel(b))),
  );

  // Editing goes through a policy proposal: shown to those who may propose one.
  const policy = $derived(policyState.data);
  const canEdit = $derived(!!policy?.settings.editable && !!policy?.me.can_propose);
  let editing = $state<{ team?: TeamInfo } | null>(null);

  const groupDesc = (g: string) => policy?.base.document.groups[g]?.description ?? policy?.managed?.groups[g]?.description;

  const MEMBERS_HELP =
    'Groups of the sign-in directory (AWS IAM Identity Center) and IAM roles of the pipelines. They are declared in the gate configuration, kept in Terraform: they change through a Terraform change, not here.';
</script>

<header class="head">
  <div class="trow">
    <div>
      <p class="eyebrow">{t('Teams')}</p>
      <h1>{t('Who manages what')}</h1>
    </div>
    {#if canEdit}<button class="btn primary" type="button" onclick={() => (editing = {})}><Icon name="plus" size={14} />{t('New team')}</button>{/if}
  </div>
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
      {@const granted = caps.filter((c) => c.yes)}
      {@const pct = caps.length ? Math.round((100 * granted.length) / caps.length) : 0}
      {@const members = d?.members ?? tm.members}
      {@const chips = members ? memberChips(members, memberLabel, groupDesc) : []}
      {@const desc = teamBlurb(d ?? tm)}
      <section class="card team" class:mine>
        <div class="thead">
          <TeamLogo team={d ?? tm} />
          <div class="ident">
            <h2><a href={teamHref(tm.name)} aria-label={t('Open team {name}', { name: tm.name })}>{teamLabel(d ?? tm)}</a></h2>
            <p class="id mono">{t('team {name}', { name: tm.name })}{#if mine}{t(' · yours')}{/if}</p>
          </div>
          {#if canEdit && tm.kind === 'declared'}
            <button class="btn quiet icon" type="button" title={t('Edit name, logo and description')} aria-label={t('Edit team {name}', { name: teamLabel(d ?? tm) })} onclick={() => (editing = { team: d ?? tm })}><Icon name="edit" size={14} /></button>
          {/if}
        </div>
        {#if desc}<p class="desc">{desc}</p>{/if}
        {#if tm.warning}<p class="warn"><Icon name="alert" size={13} />{tm.warning}</p>{/if}

        {#if caps.length}
          <details class="fold caps">
            <summary>
              <span class="sec">{t('Rights')}</span>
              <span class="meter" role="img" aria-label={t('{pct}% of the rights of the gate', { pct })}><i style:width="{pct}%"></i></span>
              <span class="pct num">{pct} %</span>
              <Icon name="chevron" size={12} />
            </summary>
            <p class="hint">{t('{n} of the {total} rights of the gate. The team may:', { n: granted.length, total: caps.length })}</p>
            <ul class="rights">
              {#each granted as c (c.action)}
                <li>
                  <span class="rk y"><Icon name="check" size={12} /></span>
                  <span>{c.label}{#if c.where || c.scope}<small>{[c.where, c.scope].filter(Boolean).join(' · ')}</small>{/if}</span>
                </li>
              {/each}
            </ul>
          </details>
        {:else}
          <div>
            <p class="sec">{t('Rights')}</p>
            {#if d === undefined}
              <div class="skeleton line"></div>
            {:else if tm.roles.length}
              <p class="chips">{#each tm.roles as r (r)}<span class="chip mono">{r}</span>{/each}</p>
              <p class="hint">{t("What each role allows per zone is shown to the team's members and to policy readers.")}</p>
            {:else}
              <p class="hint">{t('No binding or API key names this team: its members get no role from it.')}</p>
            {/if}
          </div>
        {/if}

        <div>
          <p class="sec">{t('Members')} <InfoTip label={t('Where the members come from')} text={t(MEMBERS_HELP)} /></p>
          {#if chips.length}
            <ul class="people">
              {#each chips as m, i (i)}
                <li class="person {m.kind}" title={m.title}>
                  <Icon name={m.kind === 'pipeline' ? 'pipeline' : m.kind === 'group' ? 'team' : 'human'} size={13} />
                  <span>{m.label}</span>
                  <small>{m.kind === 'group' ? t('group') : m.kind === 'pipeline' ? t('pipeline') : ''}</small>
                </li>
              {/each}
            </ul>
          {:else if members}
            <p class="hint">{t('The team declares no member.')}</p>
          {:else if tm.kind === 'declared'}
            <p class="hint">{t('Members are shown to policy readers.')}</p>
          {:else}
            <p class="hint">{tm.kind === 'store' ? t('Nobody: no binding, API key or declaration names this team.') : t('Members come from the bindings and claims that name the team.')}</p>
          {/if}
        </div>
      </section>
    {/each}
  </div>
{/if}

{#if editing && policy}
  <TeamEditor {policy} team={editing.team} taken={(list?.teams ?? []).map((x) => x.name)} onclose={() => (editing = null)} />
{/if}

<style>
  .head {
    margin-bottom: 26px;
  }
  .trow {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    justify-content: space-between;
    gap: var(--s3);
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
  .btn.primary {
    background: var(--seal-ink);
    color: var(--sheet);
    border-color: transparent;
    gap: 6px;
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
    align-items: start;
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
  .sec {
    display: flex;
    align-items: center;
    gap: 6px;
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
    gap: 10px;
    cursor: pointer;
    list-style: none;
  }
  .fold > summary .sec {
    margin: 0;
  }
  .fold > summary::-webkit-details-marker {
    display: none;
  }
  .fold > summary :global(svg) {
    flex: none;
    color: var(--ink-3);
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
  .meter {
    flex: 1;
    max-width: 220px;
    height: 6px;
    border-radius: 99px;
    background: var(--rule-soft);
    overflow: hidden;
  }
  .meter i {
    display: block;
    height: 100%;
    border-radius: 99px;
    background: var(--accent, var(--seal-ink));
  }
  .pct {
    font-size: 13px;
    font-weight: 600;
    color: var(--ink);
  }
  .caps .hint {
    margin-top: 10px;
  }
  .rights {
    list-style: none;
    margin: 8px 0 0;
    padding: 8px 12px;
    display: grid;
    gap: 6px;
    background: var(--well);
    border-radius: 12px;
    font-size: 13px;
    color: var(--ink-2);
  }
  .rights li {
    display: flex;
    gap: 8px;
    align-items: flex-start;
  }
  .rights small {
    display: block;
    font-size: 12px;
    color: var(--ink-3);
    overflow-wrap: anywhere;
  }
  .rk {
    flex: none;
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
  .chips,
  .people {
    list-style: none;
    margin: 0;
    padding: 0;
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
    gap: 6px;
    max-width: 100%;
    padding: 4px 12px 4px 10px;
    border-radius: 999px;
    background: var(--well);
    font-size: 13px;
    color: var(--ink);
  }
  .person :global(svg) {
    flex: none;
    color: var(--ink-3);
  }
  .person span {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .person small {
    color: var(--ink-3);
    font-size: 11.5px;
  }
  .line {
    height: 40px;
  }
</style>
