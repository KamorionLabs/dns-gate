<script lang="ts">
  import { api } from '../lib/api';
  import type { ZoneSummary } from '../lib/types';
  import { router, href, zoneHref, journalHref, teamsHref, policyHref, connectHref } from '../lib/router.svelte';
  import { inbox } from '../lib/inbox.svelte';
  import { lastZone } from '../lib/look.svelte';
  import Icon from './Icon.svelte';
  import { t, num } from '../lib/i18n';

  let zones = $state<ZoneSummary[]>([]);
  $effect(() => {
    api
      .zones()
      .then((z) => (zones = z.filter((x) => !x.unmanaged).sort((a, b) => b.rrsets - a.rrsets || a.zone.localeCompare(b.zone))))
      .catch(() => (zones = []));
  });

  const current = $derived(router.route.name === 'zone' ? router.route.zone : null);
  // "Records" opens the zone in view, else the one opened last, else the largest.
  const recordsZone = $derived(current ?? (zones.some((z) => z.zone === lastZone()) ? lastZone() : zones[0]?.zone) ?? null);
  const section = $derived(
    router.route.name === 'zone'
      ? 'records'
      : router.route.name === 'journal'
        ? 'journal'
        : router.route.name === 'connect'
          ? 'connect'
          : router.route.name === 'policy' || router.route.name === 'proposal'
            ? 'policy'
            : ['teams', 'team', 'transfers', 'transfer'].includes(router.route.name)
              ? 'teams'
              : 'home',
  );
</script>

<aside class="side" aria-label={t('Navigation')}>
  <p class="label">{t('Navigation')}</p>
  <nav>
    <a href={href('/')} aria-current={section === 'home' ? 'page' : undefined}><Icon name="grid" size={15} />{t('Overview')}</a>
    {#if recordsZone}
      <a href={zoneHref(recordsZone)} aria-current={section === 'records' ? 'page' : undefined}><Icon name="list" size={15} />{t('Records')}</a>
    {/if}
    <a href={journalHref()} aria-current={section === 'journal' ? 'page' : undefined}><Icon name="history" size={15} />{t('Activity')}</a>
    <a href={teamsHref()} aria-current={section === 'teams' ? 'page' : undefined}>
      <Icon name="team" size={15} />{t('Teams')}
      {#if inbox.count}<span class="badge" title={t(inbox.count === 1 ? '{n} transfer waiting for your decision' : '{n} transfers waiting for your decision', { n: inbox.count })}>{inbox.count}</span>{/if}
    </a>
    <a href={policyHref()} aria-current={section === 'policy' ? 'page' : undefined}><Icon name="shield" size={15} />{t('Members and rights')}</a>
    <a href={connectHref()} aria-current={section === 'connect' ? 'page' : undefined}><Icon name="key" size={15} />{t('Connect')}</a>
  </nav>

  {#if zones.length}
    <p class="label">{t('Zones')}</p>
    <nav class="zones">
      {#each zones as z (z.zone)}
        <a href={zoneHref(z.zone)} aria-current={current === z.zone ? 'page' : undefined}>
          <span class="name">{z.zone}</span>
          {#if z.tainted}<span class="warn" title={t(z.tainted === 1 ? '1 drifted' : '{n} drifted', { n: z.tainted })}></span>{/if}
          <span class="n">{num(z.rrsets)}</span>
        </a>
      {/each}
    </nav>
  {/if}
</aside>

<style>
  .side {
    width: 232px;
    flex: none;
    padding: var(--s6) var(--s3);
    border-right: 1px solid var(--rule);
    background: var(--sheet);
    position: sticky;
    top: 52px;
    align-self: flex-start;
    max-height: calc(100vh - 52px);
    overflow-y: auto;
  }
  .label {
    margin: 0 var(--s3) var(--s2);
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--ink-4);
  }
  nav {
    display: flex;
    flex-direction: column;
    gap: 2px;
    margin-bottom: var(--s6);
  }
  nav a {
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: 7px var(--s3);
    border-radius: var(--r-sm);
    color: var(--ink-2);
    text-decoration: none;
    font-weight: 500;
  }
  nav a:hover {
    background: var(--well);
    color: var(--ink);
  }
  nav a[aria-current='page'] {
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
    font-weight: 600;
  }
  .badge {
    margin-left: auto;
    min-width: 18px;
    padding: 0 6px;
    border-radius: 999px;
    background: var(--wax);
    color: #fff;
    font-size: 11px;
    text-align: center;
  }
  .zones a {
    font-weight: 400;
  }
  .name {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .warn {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--wax);
  }
  .n {
    font-size: var(--t-caption);
    color: var(--ink-4);
    font-variant-numeric: tabular-nums;
  }
  @media (max-width: 900px) {
    .side {
      display: none;
    }
  }
</style>
