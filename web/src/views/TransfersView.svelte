<script lang="ts">
  import { api } from '../lib/api';
  import type { Me, Transfer, TransferStatus } from '../lib/types';
  import { router } from '../lib/router.svelte';
  import TeamsNav from '../components/teams/TeamsNav.svelte';
  import TransferItem from '../components/teams/TransferItem.svelte';
  import { renameRule, transferRule } from '../lib/teams';
  import { inbox } from '../lib/inbox.svelte';
  import { t } from '../lib/i18n';
  import { look } from '../lib/look.svelte';
  import InfoTip from '../components/kzone/InfoTip.svelte';

  const tabs: { key: TransferStatus | ''; label: string }[] = [
    { key: 'proposed', label: 'Waiting for approval' },
    { key: 'applying', label: 'Being applied' },
    { key: 'applied', label: 'Applied' },
    { key: 'rejected', label: 'Rejected' },
    { key: 'failed', label: 'Failed' },
    { key: 'expired', label: 'Expired' },
    { key: '', label: 'All' },
  ];
  // Kamorion layout: three plain tabs, each grouping the gate's statuses.
  const kam = $derived(look.brand === 'kamorion');
  const ktabs: { key: string; label: string; statuses: TransferStatus[] }[] = [
    { key: 'pending', label: 'Waiting for approval', statuses: ['proposed', 'applying', 'failed'] },
    { key: 'approved', label: 'Approved transfers', statuses: ['applied'] },
    { key: 'refused', label: 'Refused or expired', statuses: ['rejected', 'expired'] },
  ];
  const ktab = $derived(ktabs.find((k) => k.key === router.params.get('status')) ?? ktabs[0]!);
  const raw = $derived(router.params.get('status') ?? 'proposed');
  // shortcut: the API filters by one status, so Kamorion tabs read every transfer and filter here; fine while transfers stay a few hundred.
  const status = $derived(kam ? '' : ((raw === 'all' ? '' : raw) as TransferStatus | ''));
  const waiting = $derived(kam ? ktab.key === 'pending' : status === 'proposed');
  const zone = $derived(router.params.get('zone') ?? '');

  let list = $state<Transfer[] | null>(null);
  let next = $state<string | undefined>(undefined);
  let error = $state<string | null>(null);
  let me = $state<Me | null>(null);
  let more = $state(false);

  $effect(() => {
    api.me().then((m) => (me = m)).catch(() => (me = null));
  });

  $effect(() => {
    const q = { status: status || undefined, zone: zone || undefined, limit: 50 };
    list = null;
    error = null;
    api
      .transfers(q)
      .then((p) => {
        list = p.transfers;
        next = p.next_cursor;
      })
      .catch((e: Error) => (error = e.message));
  });

  async function loadMore() {
    if (!next) return;
    more = true;
    try {
      const p = await api.transfers({ status: status || undefined, zone: zone || undefined, limit: 50, cursor: next });
      list = [...(list ?? []), ...p.transfers];
      next = p.next_cursor;
    } catch (e) {
      error = (e as Error).message;
    } finally {
      more = false;
    }
  }

  // The requests the user may decide come first in the inbox.
  const inTab = $derived(kam ? (list ?? []).filter((x) => ktab.statuses.includes(x.status)) : (list ?? []));
  const shown = $derived(waiting ? [...inTab.filter((t) => t.can_decide), ...inTab.filter((t) => !t.can_decide)] : inTab);
  const mine = $derived(inTab.filter((t) => t.can_decide).length);
  // Who may approve a transfer or a rename, per the gate's setting.
  const rulesText = $derived(
    inbox.secondApprover === false
      ? t('Moving record sets to another team is asked for, then approved by someone, the requester included, who for every record set of the request may write it through the roles of the owner team or holds dns.ownership.approve on it. The gate does not require a second approver: whoever asks may apply it at once, and the journal keeps both steps. A team rename needs {rule}.',
        { rule: renameRule(false) },)
      : inbox.secondApprover
        ? t('Moving record sets to another team takes two people: someone asks, then another person approves who, for every record set of the request, may write it through the roles of the owner team or holds dns.ownership.approve on it. Nobody approves their own request, even under another identity, and only people approve, not pipelines. A team rename needs {rule}.',
        { rule: renameRule(true) },)
        : t('Moving record sets to another team is asked for, then approved by {who}. A team rename needs {rule}.', { who: transferRule(''), rule: renameRule() }),
  );
</script>



{#if look.brand === 'kamorion'}
  <header class="head kam">
    <p class="eyebrow">{t('Transfers')}</p>
    <h1>{t('Transfer requests')}</h1>
    <p class="meta">
      {t('Requests from a team, such as the IT team, to take over record sets of another team. Approve or refuse the ones waiting for you: a transfer changes who manages the records, never the DNS answer.')}
      <InfoTip label={t('Who may approve a transfer')} text={rulesText} />
    </p>
  </header>
{:else}
  <header class="head">
    <p class="eyebrow">{t('Teams')}</p>
    <h1>{t('Ownership transfers')}</h1>
    <p class="meta">{rulesText}</p>
  </header>
{/if}

<TeamsNav active="transfers" />

<div class="toolbar">
  <div class="tabs" role="tablist" aria-label={t('Transfer status')}>
    {#if kam}
      {#each ktabs as tab (tab.key)}
        <button role="tab" type="button" aria-selected={ktab.key === tab.key} onclick={() => router.setParams({ status: tab.key === 'pending' ? undefined : tab.key })}>{t(tab.label)}</button>
      {/each}
    {:else}
      {#each tabs as tab (tab.key)}
        <button role="tab" type="button" aria-selected={status === tab.key} onclick={() => router.setParams({ status: tab.key === 'proposed' ? undefined : tab.key || 'all' })}>{t(tab.label)}</button>
      {/each}
    {/if}
  </div>
  {#if zone}
    <span class="zf">{t('Zone')} <span class="mono">{zone}</span> <button class="btn quiet small" type="button" onclick={() => router.setParams({ zone: undefined })}>{t('Show every zone')}</button></span>
  {/if}
</div>

{#if error}
  <div class="empty"><strong>{t('Transfers could not be loaded')}</strong>{error}</div>
{:else if !list}
  <div class="skeleton bar"></div>
{:else if shown.length === 0 && !next}
  <div class="empty">
    <strong>{t('Nothing here')}</strong>
    {waiting ? t('No transfer is waiting for approval. Ask for one from a zone: select record sets of a team, then Transfer.') : t('No transfer with this status.')}
  </div>
{:else}
  {#if waiting}
    <p class="lead">{mine ? t('{n} waiting for your decision.', { n: mine }) : t('None of them waits for your decision.')}</p>
  {/if}
  <ol class="list">
    {#each shown as t (t.id)}<TransferItem {t} {me} />{/each}
  </ol>
  {#if next}<button class="btn more" type="button" disabled={more} onclick={loadMore}>{more ? t('Loading…') : t('Show older transfers')}</button>{/if}
{/if}

<style>
  .head {
    display: grid;
    gap: var(--s2);
    margin-bottom: var(--s5);
  }
  h1 {
    font-size: var(--t-h2);
    letter-spacing: -0.015em;
  }
  .meta {
    color: var(--ink-3);
    max-width: 80ch;
  }
  /* Kamorion headings, as on the other pages of the layout. */
  .kam {
    gap: 6px;
    margin-bottom: 26px;
  }
  .kam .eyebrow {
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--accent, var(--seal-ink));
  }
  .kam h1 {
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.025em;
    color: var(--seal-ink);
  }
  .kam .meta {
    max-width: 760px;
    font-size: 14.5px;
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s3);
    margin-bottom: var(--s4);
  }
  .tabs {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 2px;
    padding: 3px;
    border-radius: var(--r-lg);
    background: var(--well);
    border: 1px solid var(--rule-soft);
  }
  .tabs button {
    height: 28px;
    padding: 0 12px;
    border: 0;
    border-radius: 7px;
    background: transparent;
    color: var(--ink-3);
    cursor: pointer;
    font-weight: 500;
  }
  .tabs button[aria-selected='true'] {
    background: var(--sheet-raised);
    color: var(--ink);
    box-shadow: 0 0 0 1px var(--rule);
  }
  .zf {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--ink-2);
  }
  .btn.small {
    height: 26px;
    padding: 0 var(--s2);
    font-size: 12px;
  }
  .lead {
    color: var(--ink-2);
    margin-bottom: var(--s2);
  }
  .list {
    list-style: none;
    margin: 0;
    padding: 0;
    border-top: 1px solid var(--rule);
    max-width: 980px;
  }
  .more {
    margin-top: var(--s4);
  }
  .bar {
    height: 200px;
  }
</style>
