<script lang="ts">
  import { api } from '../lib/api';
  import type { ZoneSummary } from '../lib/types';
  import { router, href, zoneHref, journalHref, teamsHref, policyHref } from '../lib/router.svelte';
  import { inbox } from '../lib/inbox.svelte';
  import { lastZone } from '../lib/look.svelte';
  import Icon from './Icon.svelte';
  import { t, num } from '../lib/i18n';

  const REPO = 'https://github.com/KamorionLabs/dns-gate';
  let version = $state('');
  $effect(() => {
    api
      .gateInfo()
      .then((g) => (version = g.version))
      .catch(() => (version = ''));
  });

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
  </nav>

  {#if zones.length}
    <p class="label">{t('Zones')}</p>
    <nav class="zones">
      {#each zones as z (z.zone)}
        <a href={zoneHref(z.zone)} aria-current={current === z.zone ? 'page' : undefined}>
          <span class="name">{z.zone}</span>
          <span class="n">{num(z.rrsets)}</span>
        </a>
      {/each}
    </nav>
  {/if}

  <p class="foot">
    <a href={REPO} target="_blank" rel="noopener">DNS Gate</a>{#if version}<span class="mono ver">{version}</span>{/if}<br />
    {t('Made by')} <a href="https://kamorion.com" target="_blank" rel="noopener">Kamorion</a>
  </p>
</aside>

<style>
  /* Measures of the Kamorion mockup (sidebar). */
  .side {
    width: 232px;
    flex: none;
    display: flex;
    flex-direction: column;
    padding: 18px 0 0;
    background: var(--sheet);
    box-shadow: 1px 0 0 var(--rule);
    position: sticky;
    top: 60px;
    align-self: flex-start;
    height: calc(100vh - 60px);
    overflow-y: auto;
  }
  .label {
    margin: 0;
    padding: 14px 20px 6px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--ink-3);
  }
  .label:first-child {
    padding-top: 12px;
  }
  nav {
    display: flex;
    flex-direction: column;
  }
  nav a {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 1px 10px;
    padding: 9px 12px;
    border-radius: 10px;
    color: var(--ink-2);
    text-decoration: none;
    font-size: 13.5px;
  }
  nav a:hover {
    background: var(--well);
  }
  nav a[aria-current='page'] {
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
    font-weight: 600;
  }
  nav a :global(.icon) {
    opacity: 0.8;
  }
  .badge {
    margin-left: auto;
    min-width: 18px;
    padding: 0 6px;
    border-radius: 999px;
    background: var(--wax);
    color: #fff;
    font-size: 11px;
    font-weight: 600;
    text-align: center;
  }
  .name {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .n {
    font-size: 12px;
    color: var(--ink-3);
    font-variant-numeric: tabular-nums;
  }
  .foot {
    margin: auto 0 0;
    padding: 12px 16px;
    border-top: 1px solid var(--rule-soft);
    font-size: 12px;
    line-height: 1.6;
    color: var(--ink-3);
  }
  .ver {
    margin-left: 6px;
  }
  .foot a {
    color: var(--accent, var(--seal-ink));
    text-decoration: none;
  }
  @media (max-width: 900px) {
    .side {
      display: none;
    }
  }
</style>
