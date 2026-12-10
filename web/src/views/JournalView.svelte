<script lang="ts">
  import { untrack } from 'svelte';
  import { api } from '../lib/api';
  import type { AuditEntry, AuditQuery, ZoneSummary } from '../lib/types';
  import { router } from '../lib/router.svelte';
  import { dayLabel } from '../lib/format';
  import { isRead } from '../lib/journal';
  import AuditItem from '../components/AuditItem.svelte';
  import KAuditRow from '../components/kjournal/KAuditRow.svelte';
  import { inKind, kindFromDecision, type ActivityKind } from '../components/kjournal/diffline';
  import { look } from '../lib/look.svelte';
  import Icon from '../components/Icon.svelte';
  import { t } from '../lib/i18n';

  const periods: { key: string; label: string; minutes?: number }[] = [
    { key: '24h', label: 'Last 24 hours', minutes: 24 * 60 },
    { key: '7d', label: 'Last 7 days', minutes: 7 * 24 * 60 },
    { key: '30d', label: 'Last 30 days', minutes: 30 * 24 * 60 },
    { key: '', label: 'All time' },
  ];
  const categories = [
    { key: '', label: 'Everyone' },
    { key: 'pipeline', label: 'Pipelines' },
    { key: 'human', label: 'Humans' },
    { key: 'key', label: 'API keys' },
  ];
  const decisions = [
    { key: '', label: 'All' },
    { key: 'allow', label: 'Applied' },
    { key: 'deny', label: 'Refused' },
    { key: 'error', label: 'Failed' },
  ];

  // Kamorion tabs, by kind of event, counted over the whole history (loaded at once, see fill).
  const kinds: { key: ActivityKind; label: string }[] = [
    { key: '', label: 'Everything' },
    { key: 'change', label: 'Record changes' },
    { key: 'transfer', label: 'Adoptions and transfers' },
    { key: 'drift', label: 'Outside the gate' },
    { key: 'refused', label: 'Refusals and failures' },
  ];

  const PAGE = 25;
  // The Kamorion tabs count every event: pages this large, up to KPAGES of them, before "Load older events".
  const KPAGE = 500;
  const KPAGES = 10;
  let zones = $state<ZoneSummary[]>([]);
  let entries = $state<AuditEntry[] | null>(null);
  let cursor = $state<string | undefined>(undefined);
  let loadingMore = $state(false);
  let error = $state<string | null>(null);
  let subjectInput = $state(router.params.get('subject') ?? '');

  $effect(() => {
    api.zones().then((z) => (zones = z)).catch(() => (zones = []));
  });

  const p = (k: string) => router.params.get(k) ?? '';
  const filters = $derived({
    zone: p('zone'),
    subject: p('subject'),
    category: p('category'),
    decision: p('decision'),
    period: p('period'),
  });

  // The Kamorion layout only filters by zone and actor; its tabs filter what is loaded.
  const kam = $derived(look.brand === 'kamorion');

  function buildQuery(): AuditQuery {
    const period = kam ? undefined : periods.find((x) => x.key === filters.period);
    return {
      zone: filters.zone || undefined,
      subject: filters.subject || undefined,
      category: (!kam && filters.category) || undefined,
      decision: (!kam && filters.decision) || undefined,
      since: period?.minutes ? new Date(Date.now() - period.minutes * 60_000).toISOString() : undefined,
      limit: kam ? KPAGE : PAGE,
    };
  }

  // Reads and dry runs are hidden unless asked for; pages are fetched until
  // enough writes, refusals and drift events show (or a few pages were read).
  const includeReads = $derived(!kam && p('reads') === '1');
  let generation = 0;

  async function fill(q: AuditQuery, from: string | undefined, gen: number, start: AuditEntry[]) {
    let got = start;
    let next = from;
    let pages = 0;
    const wanted = start.filter((e) => includeReads || !isRead(e)).length + PAGE;
    do {
      const page = await api.audit({ ...q, cursor: next });
      if (gen !== generation) return;
      got = [...got, ...page.entries];
      next = page.next_cursor;
      pages++;
    } while (next && (kam ? pages < KPAGES : !includeReads && pages < 6 && got.filter((e) => !isRead(e)).length < wanted - PAGE / 2));
    entries = got;
    cursor = next;
  }

  // Fetches again only when the query changes, not on a Kamorion tab switch.
  const queryKey = $derived(
    JSON.stringify([filters.zone, filters.subject, includeReads, ...(kam ? [] : [filters.category, filters.decision, filters.period])]),
  );
  $effect(() => {
    void queryKey;
    const q = untrack(buildQuery);
    const gen = ++generation;
    entries = null;
    error = null;
    fill(q, undefined, gen, []).catch((e: Error) => gen === generation && (error = e.message));
  });

  async function loadMore() {
    if (!cursor) return;
    loadingMore = true;
    const gen = generation;
    try {
      await fill(buildQuery(), cursor, gen, entries ?? []);
    } catch (e) {
      error = (e as Error).message;
    } finally {
      loadingMore = false;
    }
  }

  let debounce: ReturnType<typeof setTimeout> | undefined;
  function onSubject(v: string) {
    subjectInput = v;
    clearTimeout(debounce);
    debounce = setTimeout(() => router.setParams({ subject: v.trim() || undefined }), 250);
  }

  const groups = $derived.by(() => {
    const out: { day: string; label: string; items: AuditEntry[] }[] = [];
    const today = new Date().toDateString();
    const yesterday = new Date(Date.now() - 86_400_000).toDateString();
    for (const e of shown) {
      const d = new Date(e.time).toDateString();
      let g = out[out.length - 1];
      if (!g || g.day !== d) {
        g = { day: d, label: d === today ? t('Today') : d === yesterday ? t('Yesterday') : dayLabel(e.time), items: [] };
        out.push(g);
      }
      g.items.push(e);
    }
    return out;
  });

  const shown = $derived((entries ?? []).filter((e) => includeReads || !isRead(e)));
  const hiddenReads = $derived((entries?.length ?? 0) - shown.length);
  const refused = $derived(shown.filter((e) => e.decision !== 'allow').length);
  const active = $derived(Object.values(filters).some(Boolean));
  // An older link with a decision filter lands on the nearest tab.
  const kind = $derived.by((): ActivityKind => {
    const k = p('kind');
    return k && kinds.some((x) => x.key === k) ? (k as ActivityKind) : kindFromDecision(filters.decision);
  });
  const kshown = $derived(shown.filter((e) => inKind(e, kind)));
</script>

{#snippet controls()}
  <label class="field">
    <span class="sr-only">{t('Zone')}</span>
    <select value={filters.zone} onchange={(e) => router.setParams({ zone: e.currentTarget.value || undefined })}>
      <option value="">{t('All zones')}</option>
      {#each zones as z (z.zone)}<option value={z.zone}>{z.zone}</option>{/each}
    </select>
    <span class="chev"><Icon name="chevron" size={12} /></span>
  </label>
  <label class="field who">
    <Icon name="search" size={14} />
    <span class="sr-only">{t('Actor')}</span>
    <input type="search" placeholder={t('Actor: role, repo, email, key…')} value={subjectInput} oninput={(e) => onSubject(e.currentTarget.value)} />
  </label>
  <div class="seg" role="radiogroup" aria-label={t('Actor category')}>
    {#each categories as c (c.key)}
      <button type="button" role="radio" aria-checked={filters.category === c.key} onclick={() => router.setParams({ category: c.key || undefined })}>{t(c.label)}</button>
    {/each}
  </div>
  <div class="seg" role="radiogroup" aria-label={t('Decision')}>
    {#each decisions as d (d.key)}
      <button type="button" role="radio" class={d.key} aria-checked={filters.decision === d.key} onclick={() => router.setParams({ decision: d.key || undefined })}>{t(d.label)}</button>
    {/each}
  </div>
  <label class="field">
    <span class="sr-only">{t('Period')}</span>
    <select value={filters.period} onchange={(e) => router.setParams({ period: e.currentTarget.value || undefined })}>
      {#each periods as pr (pr.key)}<option value={pr.key}>{t(pr.label)}</option>{/each}
    </select>
    <span class="chev"><Icon name="chevron" size={12} /></span>
  </label>
  <label class="toggle" title={t('Also show lookups and dry runs: lists, reads, plans and adoption previews')}>
    <input type="checkbox" checked={includeReads} onchange={(e) => router.setParams({ reads: e.currentTarget.checked ? '1' : undefined })} />
    {t('Include reads')}
  </label>
  {#if active}
    <button
      class="btn quiet"
      type="button"
      onclick={() => {
        subjectInput = '';
        router.setParams({ zone: undefined, subject: undefined, category: undefined, decision: undefined, period: undefined, reads: undefined });
      }}>{t('Clear')}</button
    >
  {/if}
{/snippet}

{#snippet summary()}
  <span class="num">{shown.length}</span>{cursor ? '+' : ''} {t('events')}{#if refused}, <span class="num refused">{refused}</span> {t('refused or failed')}{/if}{#if hiddenReads}<span class="sep" aria-hidden="true">{' · '}</span><span class="num">{hiddenReads}</span> {t(hiddenReads === 1 ? 'read hidden' : 'reads hidden')}{/if}
{/snippet}

{#snippet more()}
  {#if cursor}
    <div class="more">
      <button class="btn" type="button" onclick={loadMore} disabled={loadingMore}>{loadingMore ? t('Loading…') : t('Load older events')}</button>
    </div>
  {/if}
{/snippet}

{#if look.brand === 'kamorion'}
  <header class="khead">
    <p class="keyebrow">{t('Journal')}</p>
    <h1 class="kh1">{t('Activity')}</h1>
    <p class="klead">{t('Everything that happened on the zones: changes, adoptions, transfers between teams and refusals.')}</p>
  </header>

  <section class="kcard">
    <div class="kfilters">
      <label class="field ksearch">
        <Icon name="search" size={14} />
        <span class="sr-only">{t('Actor')}</span>
        <input type="search" placeholder={t('Actor: role, repo, email, key…')} value={subjectInput} oninput={(e) => onSubject(e.currentTarget.value)} />
      </label>
      <label class="field">
        <span class="sr-only">{t('Zone')}</span>
        <select value={filters.zone} onchange={(e) => router.setParams({ zone: e.currentTarget.value || undefined })}>
          <option value="">{t('All zones')}</option>
          {#each zones as z (z.zone)}<option value={z.zone}>{z.zone}</option>{/each}
        </select>
        <span class="chev"><Icon name="chevron" size={12} /></span>
      </label>
    </div>
    <div class="ktabs" role="tablist" aria-label={t('Kind of event')}>
      {#each kinds as k (k.key)}
        <button type="button" role="tab" aria-selected={kind === k.key} onclick={() => router.setParams({ kind: k.key || undefined, decision: undefined })}
          >{t(k.label)} <span class="kcount num">{#if entries}{shown.filter((e) => inKind(e, k.key)).length}{cursor ? '+' : ''}{/if}</span></button
        >
      {/each}
    </div>
    <div class="kbody">
      {#if error}
        <div class="empty"><strong>{t('The journal could not be loaded')}</strong>{error}</div>
      {:else if !entries}
        <div class="loading">
          {#each [0, 1, 2] as i (i)}<div class="skeleton row"></div>{/each}
        </div>
      {:else if kshown.length === 0}
        <div class="empty">
          <strong>{t('Nothing recorded')}</strong>
          {t('No event matches these filters.')}
        </div>
        {@render more()}
      {:else}
        {#each kshown as e (e.request_id + e.time)}<KAuditRow entry={e} />{/each}
        {@render more()}
      {/if}
    </div>
  </section>
{:else}
<header class="head">
  <p class="eyebrow">{t('Journal')}</p>
  <h1>{t('Every write, refusal and drift, newest first')}</h1>
  {#if entries}
    <p class="meta">
      {@render summary()}
    </p>
  {/if}
</header>

<div class="filters">
{@render controls()}
</div>

{#if error}
  <div class="empty"><strong>{t('The journal could not be loaded')}</strong>{error}</div>
{:else if !entries}
  <div class="loading">
    {#each [0, 1, 2] as i (i)}<div class="skeleton row"></div>{/each}
  </div>
{:else if shown.length === 0}
  <div class="empty">
    <strong>{t('Nothing recorded')}</strong>
    {#if hiddenReads}{t('Only reads match these filters: turn on Include reads to see them.')}{:else}{t('No event matches these filters.')}{/if}
  </div>
{:else}
  <div class="timeline">
    {#each groups as g (g.day)}
      <section>
        <h2 class="day">{g.label} <span class="dcount num">{t(g.items.length === 1 ? '{n} event' : '{n} events', { n: g.items.length })}</span></h2>
        {#each g.items as e (e.request_id + e.time)}<AuditItem entry={e} />{/each}
      </section>
    {/each}
  </div>
  {@render more()}
{/if}
{/if}

<style>
  .head {
    display: grid;
    gap: var(--s2);
    margin-bottom: var(--s6);
  }
  h1 {
    font-size: var(--t-h2);
    letter-spacing: -0.015em;
  }
  .meta {
    color: var(--ink-3);
  }
  .refused {
    color: var(--wax);
    font-weight: 600;
  }
  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s2);
    padding-bottom: var(--s5);
    margin-bottom: var(--s6);
    border-bottom: 1px solid var(--rule);
  }
  .who input {
    width: 220px;
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 32px;
    padding: 0 var(--s2);
    color: var(--ink-2);
    cursor: pointer;
    user-select: none;
  }
  .toggle input {
    width: 15px;
    height: 15px;
    margin: 0;
    accent-color: var(--seal-ink);
  }
  .seg {
    display: inline-flex;
    padding: 2px;
    gap: 2px;
    border-radius: var(--r-md);
    background: var(--well);
    border: 1px solid var(--rule-soft);
  }
  .seg button {
    height: 26px;
    padding: 0 10px;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: var(--ink-3);
    cursor: pointer;
    font-weight: 500;
    font-size: 13px;
  }
  .seg button:hover {
    color: var(--ink);
  }
  .seg button[aria-checked='true'] {
    background: var(--sheet-raised);
    color: var(--ink);
    box-shadow: 0 0 0 1px var(--rule);
  }
  .seg button.deny[aria-checked='true'] {
    color: var(--wax);
  }
  .seg button.allow[aria-checked='true'] {
    color: var(--stamp);
  }
  .seg button.error[aria-checked='true'] {
    color: var(--brass);
  }
  .timeline {
    max-width: 920px;
  }
  section + section {
    margin-top: var(--s2);
  }
  .dcount {
    margin-left: var(--s2);
    font-weight: 400;
    color: var(--ink-4);
  }
  .day {
    position: sticky;
    top: 52px;
    z-index: 2;
    padding: var(--s2) 0 var(--s3) 84px;
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-2);
    background: linear-gradient(var(--paper) 70%, transparent);
  }
  .more {
    max-width: 920px;
    padding-left: 84px;
  }
  .loading {
    display: grid;
    gap: var(--s4);
    max-width: 920px;
  }
  .row {
    height: 64px;
  }
  /* Kamorion look */
  .khead {
    margin-bottom: var(--s6);
  }
  .keyebrow {
    margin: 0 0 var(--s1);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--accent, var(--seal-ink));
  }
  .kh1 {
    font-size: var(--t-h1);
    color: var(--seal-ink);
  }
  .klead {
    margin-top: var(--s2);
    color: var(--ink-3);
  }
  .kcard {
    background: var(--sheet);
    border: 1px solid var(--rule);
    border-radius: var(--r-lg);
    box-shadow: var(--lift);
    overflow: hidden;
  }
  .ktabs {
    display: flex;
    flex-wrap: wrap;
    gap: 2px;
    padding: 0 var(--s6);
    border-bottom: 1px solid var(--rule);
  }
  .ktabs button {
    padding: 14px 12px;
    border: 0;
    border-bottom: 2px solid transparent;
    background: none;
    color: var(--ink-3);
    font-size: 13px;
    cursor: pointer;
  }
  .ktabs button:hover {
    color: var(--ink);
  }
  .ktabs button[aria-selected='true'] {
    color: var(--ink);
    font-weight: 500;
    border-bottom-color: var(--accent);
  }
  .kcount {
    margin-left: 2px;
    color: var(--ink-4);
    font-size: 12px;
  }
  .kfilters {
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: var(--s4) var(--s6);
  }
  .kfilters .field {
    height: 40px;
    padding: 0 var(--s3);
    border-radius: 10px;
    background: var(--well);
    border-color: transparent;
  }
  .kfilters .field :is(input, select) {
    font: inherit;
    color: var(--ink);
  }
  .ksearch {
    flex: 1;
    min-width: 0;
    color: var(--ink-3);
  }
  .ksearch input {
    width: 100%;
  }
  .kbody .loading {
    padding: 0 var(--s6) var(--s6);
    max-width: none;
  }
  .kbody .empty {
    border-top: 1px solid var(--rule-soft);
  }
  .kbody .more {
    max-width: none;
    padding: var(--s4) var(--s6);
    border-top: 1px solid var(--rule-soft);
  }
  @media (max-width: 640px) {
    .day,
    .more {
      padding-left: 56px;
    }
    .who input {
      width: 100%;
    }
    .who {
      flex: 1 1 100%;
    }
  }
</style>
