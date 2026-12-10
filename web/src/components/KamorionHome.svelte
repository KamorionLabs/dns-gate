<script lang="ts">
  import { api } from '../lib/api';
  import type { Me, TeamInfo, ZoneSummary } from '../lib/types';
  import { href, zoneHref, teamsHref } from '../lib/router.svelte';
  import { identityLabel } from '../lib/identity';
  import { lastZone } from '../lib/look.svelte';
  import { mapLimit } from '../lib/limit';
  import { teamLabel } from '../lib/teamLabel';
  import Icon from './Icon.svelte';
  import { t, num } from '../lib/i18n';

  let { zones, me }: { zones: ZoneSummary[]; me: Me | null } = $props();

  const managed = $derived(zones.filter((z) => !z.unmanaged).sort((a, b) => b.rrsets - a.rrsets || a.zone.localeCompare(b.zone)));
  const unmanaged = $derived(zones.filter((z) => z.unmanaged).length);

  // Owner split per zone, from each team's owned zones; empty when teams are not readable.
  let teams = $state<TeamInfo[]>([]);
  let owned = $state<Record<string, Record<string, number>>>({});
  $effect(() => {
    api
      .teams()
      .then(async (l) => {
        const list = l.teams.filter((tm) => tm.rrsets > 0).sort((a, b) => b.rrsets - a.rrsets);
        const details = await mapLimit(list, 4, (tm) => api.team(tm.name).catch(() => null));
        const split: Record<string, Record<string, number>> = {};
        details.forEach((d) => d?.owned.forEach((o) => ((split[o.zone] ??= {})[d.name] = o.rrsets)));
        teams = list;
        owned = split;
      })
      .catch(() => (teams = []));
  });
  const colors = ['var(--k-team-1)', 'var(--k-team-2)', 'var(--k-team-3)', 'var(--k-team-4)'];
  const color = (i: number) => colors[i] ?? 'var(--ink-4)';

  const first = $derived(me ? identityLabel(me).label.split(/[\s@.]/)[0] : '');
  const instance = $derived(me?.ui?.instance_name);

  // Getting started: each step is done when the gate's state says so.
  const steps = $derived([
    {
      key: 'zone',
      title: t('Choose a zone'),
      text: instance ? t('The {n} zones of {name} are managed by DNS Gate.', { n: managed.length, name: instance }) : t('Every record of a zone, with its owner team and status.'),
      done: !!lastZone(),
      to: managed[0] ? zoneHref(managed[0].zone) : undefined,
    },
    {
      key: 'adopt',
      title: t('Adopt what is not managed'),
      text: t('Menu ⋯ of a record not managed by the gate, then Adopt.'),
      done: managed.length > 0 && managed.every((z) => z.foreign === 0),
      to: (() => {
        const z = managed.find((x) => x.foreign > 0);
        return z ? zoneHref(z.zone, { status: 'foreign' }) : undefined;
      })(),
    },
    { key: 'delegate', title: t('Delegate to another team'), text: t('Menu ⋯, Transfer: the DNS answer does not change.'), done: teams.length > 1, to: teamsHref() },
    { key: 'write', title: t('Change a record'), text: t('Menu ⋯, Edit: checked, applied, propagated.'), done: managed.some((z) => !!z.last_write_at), to: managed[0] ? zoneHref(managed[0].zone) : undefined },
  ]);
  const doneCount = $derived(steps.filter((s) => s.done).length);

  const GUIDE_KEY = 'dns-gate.start-dismissed';
  let dismissed = $state(read());
  function read(): boolean {
    try {
      return localStorage.getItem(GUIDE_KEY) === '1';
    } catch {
      return false;
    }
  }
  function dismiss() {
    dismissed = true;
    try {
      localStorage.setItem(GUIDE_KEY, '1');
    } catch {
      // storage unavailable: hidden for this page only
    }
  }
</script>

<header class="hello">
  {#if instance}<p class="eyebrow">{t('{name} instance', { name: instance })}</p>{/if}
  <h1>{first ? t('Hello {name}', { name: first }) : t('Overview')}</h1>
  <p class="lead">{instance ? t('Every DNS zone of {name}, managed by DNS Gate.', { name: instance }) : t('Every DNS zone, managed by DNS Gate.')}</p>
</header>

{#if !dismissed && doneCount < steps.length}
  <section class="card start" aria-labelledby="start-title">
    <div class="start-head">
      <div>
        <h2 id="start-title">{t('Getting started')}</h2>
        <p class="sub">{t('{done} of {n} steps. This guide goes away once done.', { done: doneCount, n: steps.length })}</p>
      </div>
      <button class="x" type="button" aria-label={t('Dismiss the guide')} title={t('Dismiss the guide')} onclick={dismiss}><Icon name="x" size={14} /></button>
    </div>
    <ol>
      {#each steps as s, i (s.key)}
        <li class:done={s.done}>
          <span class="tick" aria-hidden="true">{#if s.done}<Icon name="check" size={12} />{:else}{i + 1}{/if}</span>
          {#if s.to && !s.done}<a class="step" href={s.to}><strong>{s.title}</strong></a>{:else}<strong>{s.title}</strong>{/if}
          <span class="sub">{s.text}</span>
          {#if s.done}<span class="sr-only">{t('done')}</span>{/if}
        </li>
      {/each}
    </ol>
  </section>
{/if}

<div class="tiles">
  {#each managed as z (z.zone)}
    {@const split = owned[z.zone] ?? {}}
    <a class="card tile" href={zoneHref(z.zone)}>
      <span class="top"><strong class="zone">{z.zone}</strong><span class="chev" aria-hidden="true">›</span></span>
      <span class="count"><b>{num(z.rrsets)}</b>{t(z.rrsets === 1 ? 'record set' : 'record sets')}</span>
      <span class="bar" aria-hidden="true">
        {#each teams as tm, i (tm.name)}
          {@const n = split[tm.name] ?? 0}
          {#if n}<span style:width="{(100 * n) / Math.max(z.rrsets, 1)}%" style:background={color(i)}></span>{/if}
        {/each}
        {#if !teams.length && z.managed}<span style:width="{(100 * z.managed) / Math.max(z.rrsets, 1)}%" style:background={color(0)}></span>{/if}
        {#if z.foreign}<span style:width="{(100 * z.foreign) / Math.max(z.rrsets, 1)}%" style:background="var(--k-out)"></span>{/if}
      </span>
      <span class="legend">
        {#each teams as tm, i (tm.name)}
          <span><i style:background={color(i)}></i>{teamLabel(tm)} {num(split[tm.name] ?? 0)}</span>
        {/each}
        {#if !teams.length}<span><i style:background={color(0)}></i>{t('Managed')} {num(z.managed)}</span>{/if}
        <span><i style:background="var(--k-out)"></i>{t('Not managed')} {num(z.foreign)}</span>
      </span>
      {#if z.tainted || z.pending}
        <span class="flags">
          {#if z.tainted}<span class="flag" title={t('Changed directly at the DNS provider, without going through the gate: see the Activity page.')}>{t(z.tainted === 1 ? '1 drifted' : '{n} drifted', { n: z.tainted })}</span>{/if}
          {#if z.pending}<span class="flag">{t('{n} pending', { n: z.pending })}</span>{/if}
        </span>
      {/if}
    </a>
  {/each}
</div>

{#if unmanaged}
  <p class="more"><a href={href('/', { filter: 'unmanaged' })}>{t(unmanaged === 1 ? '1 zone not managed by the gate' : '{n} zones not managed by the gate', { n: num(unmanaged) })} →</a></p>
{/if}

<style>
  /* Measures of the Kamorion mockup (overview). */
  .hello {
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
    font-size: 14.5px;
    color: var(--ink-3);
  }
  .card {
    background: var(--sheet);
    border-radius: var(--r-lg);
    box-shadow: var(--lift);
  }
  .start {
    margin-bottom: 24px;
  }
  .start-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    padding: 22px 24px 16px;
  }
  h2 {
    margin: 0;
    font-size: 16px;
    font-weight: 650;
  }
  .sub {
    color: var(--ink-3);
    font-size: 12.5px;
  }
  .start-head .sub {
    margin: 4px 0 0;
    font-size: 13px;
  }
  .x {
    flex: none;
    display: grid;
    place-items: center;
    width: 30px;
    height: 30px;
    border: 0;
    border-radius: 50%;
    background: var(--well);
    color: var(--ink-3);
    cursor: pointer;
  }
  .x:hover {
    color: var(--ink);
  }
  ol {
    list-style: none;
    margin: 0;
    padding: 0 24px 24px;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
  }
  li {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 16px;
    background: var(--well);
    border-radius: 14px;
  }
  li strong {
    font-size: 13.5px;
  }
  a.step {
    color: var(--ink);
    text-decoration: none;
  }
  a.step:hover {
    text-decoration: underline;
  }
  li.done strong {
    text-decoration: line-through;
    color: var(--ink-3);
  }
  .tick {
    display: grid;
    place-items: center;
    width: 26px;
    height: 26px;
    margin-bottom: 6px;
    border-radius: 50%;
    background: var(--sheet);
    box-shadow: 0 0 0 1px var(--rule);
    color: var(--seal-ink);
    font-size: 12px;
    font-weight: 700;
  }
  li.done .tick {
    background: var(--accent, var(--stamp));
    box-shadow: none;
    color: #fff;
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
    gap: 16px;
  }
  .tile {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 20px;
    color: var(--ink);
    text-decoration: none;
    transition: transform 120ms var(--ease-out), box-shadow 120ms var(--ease-out);
  }
  .tile:hover {
    transform: translateY(-2px);
    box-shadow: 0 2px 4px rgba(3, 50, 94, 0.06), 0 12px 32px rgba(3, 50, 94, 0.1);
  }
  .top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }
  .zone {
    font-size: 15px;
    font-weight: 650;
    color: var(--seal-ink);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .chev {
    color: var(--ink-3);
  }
  .count {
    display: flex;
    align-items: baseline;
    gap: 6px;
    color: var(--ink-3);
    font-size: 13px;
    font-weight: 500;
  }
  .count b {
    font-size: 30px;
    font-weight: 700;
    letter-spacing: -0.02em;
    line-height: 1;
    color: var(--ink);
    font-variant-numeric: tabular-nums;
  }
  .bar {
    display: flex;
    height: 8px;
    border-radius: 99px;
    background: var(--rule-soft);
    overflow: hidden;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 12px;
    font-size: 12px;
    color: var(--ink-3);
  }
  .legend span {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .legend i {
    width: 8px;
    height: 8px;
    border-radius: 50%;
  }
  .flags {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .flag {
    font-size: 12px;
    padding: 3px 10px;
    border-radius: 999px;
    color: var(--brass);
    background: var(--brass-wash);
  }
  .more {
    margin-top: 24px;
  }
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
  }
  @media (max-width: 1000px) {
    ol {
      grid-template-columns: 1fr 1fr;
    }
  }
  @media (max-width: 560px) {
    ol {
      grid-template-columns: 1fr;
    }
  }
</style>
