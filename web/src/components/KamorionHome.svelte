<script lang="ts">
  import { api } from '../lib/api';
  import type { Me, TeamInfo, ZoneSummary } from '../lib/types';
  import { href, zoneHref, teamsHref } from '../lib/router.svelte';
  import { identityLabel } from '../lib/identity';
  import { lastZone } from '../lib/look.svelte';
  import { mapLimit } from '../lib/limit';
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
    { key: 'zone', title: t('Open a zone'), text: t('Every record of a zone, with its owner team and status.'), done: !!lastZone(), to: managed[0] ? zoneHref(managed[0].zone) : undefined },
    {
      key: 'adopt',
      title: t('Adopt what is not managed'),
      text: t('Adopt… in a zone: the gate takes over the existing records, nothing changes in DNS.'),
      done: managed.length > 0 && managed.every((z) => z.foreign === 0),
      to: (() => {
        const z = managed.find((x) => x.foreign > 0);
        return z ? zoneHref(z.zone, { status: 'foreign' }) : undefined;
      })(),
    },
    { key: 'delegate', title: t('Hand records to a team'), text: t('Transfer… in a zone gives records to another team; the DNS answer does not change.'), done: teams.length > 1, to: teamsHref() },
    { key: 'write', title: t('Change a record'), text: t('Checked, applied, then followed until it is live everywhere.'), done: managed.some((z) => !!z.last_write_at), to: managed[0] ? zoneHref(managed[0].zone) : undefined },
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
      <button class="btn quiet icon" type="button" aria-label={t('Dismiss the guide')} onclick={dismiss}><Icon name="x" size={14} /></button>
    </div>
    <ol>
      {#each steps as s, i (s.key)}
        <li class:done={s.done}>
          <span class="tick" aria-hidden="true">{#if s.done}<Icon name="check" size={12} />{:else}{i + 1}{/if}</span>
          {#if s.to && !s.done}<a href={s.to}><strong>{s.title}</strong></a>{:else}<strong>{s.title}</strong>{/if}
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
      <span class="count"><b>{num(z.rrsets)}</b> {t(z.rrsets === 1 ? 'record set' : 'record sets')}</span>
      <span class="bar" aria-hidden="true">
        {#each teams as tm, i (tm.name)}
          {@const n = split[tm.name] ?? 0}
          {#if n}<span style:width="{(100 * n) / Math.max(z.rrsets, 1)}%" style:background={color(i)}></span>{/if}
        {/each}
        {#if !teams.length && z.managed}<span style:width="{(100 * z.managed) / Math.max(z.rrsets, 1)}%" style:background={color(0)}></span>{/if}
      </span>
      <span class="legend">
        {#each teams as tm, i (tm.name)}
          {#if split[tm.name]}<span><i style:background={color(i)}></i>{tm.name} {num(split[tm.name] ?? 0)}</span>{/if}
        {/each}
        {#if !teams.length}<span><i style:background={color(0)}></i>{t('Managed')} {num(z.managed)}</span>{/if}
        <span><i class="hollow"></i>{t('Not managed')} {num(z.foreign)}</span>
      </span>
      {#if z.tainted || z.pending}
        <span class="flags">
          {#if z.tainted}<span class="flag wax">{t(z.tainted === 1 ? '1 drifted' : '{n} drifted', { n: z.tainted })}</span>{/if}
          {#if z.pending}<span class="flag brass">{t('{n} pending', { n: z.pending })}</span>{/if}
        </span>
      {/if}
    </a>
  {/each}
</div>

{#if unmanaged}
  <p class="more"><a href={href('/', { filter: 'unmanaged' })}>{t(unmanaged === 1 ? '1 zone not managed by the gate' : '{n} zones not managed by the gate', { n: num(unmanaged) })} →</a></p>
{/if}

<style>
  .hello {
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
    color: var(--ink-3);
  }
  .card {
    background: var(--sheet);
    border: 1px solid var(--rule);
    border-radius: var(--r-lg);
    box-shadow: var(--lift);
  }
  .start {
    padding: var(--s5) var(--s6) var(--s6);
    margin-bottom: var(--s6);
  }
  .start-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
  }
  h2 {
    margin: 0;
    font-size: var(--t-lead);
  }
  .sub {
    color: var(--ink-3);
    font-size: 12px;
  }
  .start-head .sub {
    margin: var(--s1) 0 0;
  }
  ol {
    list-style: none;
    margin: var(--s4) 0 0;
    padding: 0;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: var(--s3);
  }
  li {
    display: flex;
    flex-direction: column;
    gap: var(--s1);
    padding: var(--s3) var(--s4);
    background: var(--well);
    border-radius: var(--r-md);
  }
  li a {
    color: var(--ink);
  }
  li.done strong {
    text-decoration: line-through;
    color: var(--ink-3);
  }
  .tick {
    display: inline-grid;
    place-items: center;
    width: 22px;
    height: 22px;
    border-radius: 50%;
    background: var(--sheet);
    border: 1px solid var(--rule-strong);
    font-size: 11px;
    font-weight: 600;
    margin-bottom: var(--s1);
  }
  li.done .tick {
    background: var(--accent, var(--stamp));
    border-color: transparent;
    color: #fff;
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
    gap: var(--s4);
  }
  .tile {
    display: flex;
    flex-direction: column;
    gap: var(--s2);
    padding: var(--s4) var(--s5);
    color: var(--ink);
    text-decoration: none;
    transition: transform 120ms var(--ease-out), border-color 120ms var(--ease-out);
  }
  .tile:hover {
    border-color: var(--accent, var(--seal-ink));
    transform: translateY(-1px);
  }
  .top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--s2);
  }
  .zone {
    font-family: var(--font-record);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .chev {
    color: var(--ink-4);
    font-size: 18px;
  }
  .count {
    color: var(--ink-3);
    font-size: 12px;
  }
  .count b {
    font-size: 26px;
    color: var(--ink);
    margin-right: 2px;
    font-variant-numeric: tabular-nums;
  }
  .bar {
    display: flex;
    height: 6px;
    border-radius: 999px;
    background: var(--well);
    overflow: hidden;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s1) var(--s3);
    font-size: 11.5px;
    color: var(--ink-3);
  }
  .legend span {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .legend i {
    width: 7px;
    height: 7px;
    border-radius: 50%;
  }
  .legend i.hollow {
    background: var(--well);
    border: 1px solid var(--rule-strong);
  }
  .flags {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s1);
  }
  .flag {
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 999px;
  }
  .flag.wax {
    color: var(--wax);
    background: var(--wax-wash);
  }
  .flag.brass {
    color: var(--brass);
    background: var(--brass-wash);
  }
  .more {
    margin-top: var(--s6);
  }
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
  }
</style>
