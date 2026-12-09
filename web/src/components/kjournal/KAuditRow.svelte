<script lang="ts">
  import type { AuditEntry } from '../../lib/types';
  import { actionLabel, decisionLabel, opLabel, reasonLabel } from '../../lib/labels';
  import { isDrift, mergeTypeChanges } from '../../lib/journal';
  import { router, zoneHref } from '../../lib/router.svelte';
  import { typeLabel } from '../../lib/forwards';
  import { api } from '../../lib/api';
  import { saveStaged, takeStaged } from '../../lib/stagedDraft';
  import { inverse, mergeStaged, revertable } from './revert';
  import ActorChip from '../ActorChip.svelte';
  import ChangeDiff from '../ChangeDiff.svelte';
  import CopyText from '../CopyText.svelte';
  import Host from '../Host.svelte';
  import Icon from '../Icon.svelte';
  import RelTime from '../RelTime.svelte';
  import { t } from '../../lib/i18n';

  // One journal entry in the Kamorion look: what, who and when, the change, and its outcome.
  let { entry }: { entry: AuditEntry } = $props();
  const applied = $derived(entry.decision === 'allow');
  // A detected drift is recorded as allowed, but the gate wrote nothing.
  const drift = $derived(isDrift(entry));
  const changes = $derived(mergeTypeChanges(entry.changes ?? []));
  const single = $derived(changes.length === 1 ? changes[0] : undefined);
  const kind = $derived(applied && single ? opLabel[single.op] : actionLabel(entry.action));

  let busy = $state(false);
  let revertError = $state<string | null>(null);

  // Stages the inverse in the zone and opens it: nothing is written from here.
  async function revert() {
    const zone = entry.zone!;
    busy = true;
    revertError = null;
    try {
      const inv = await api.inventory(zone);
      // The user went elsewhere while the zone loaded: stage nothing, move nowhere.
      if (router.route.name !== 'journal') return;
      if (inv.unmanaged) {
        revertError = t('This zone is no longer managed by the gate.');
        return;
      }
      const list = inverse(entry, inv.rrsets);
      if (!list) {
        revertError = t('A record set changed since this change: open the zone and edit it there.');
        return;
      }
      saveStaged(zone, mergeStaged(takeStaged(zone), list));
      window.location.hash = zoneHref(zone);
    } catch (e) {
      revertError = (e as Error).message;
    } finally {
      busy = false;
    }
  }
</script>

<article class="row {entry.decision}">
  <div class="main">
    <div class="what">
      {#if single}
        <span class="tchip mono">{typeLabel(single.type)}</span>
        <Host host={single.host} zone={entry.zone ?? ''} />
      {:else}
        <strong>{actionLabel(entry.action)}</strong>
      {/if}
      {#if single}<span class="kind">{kind}</span>{/if}
    </div>
    <div class="meta">
      <ActorChip actor={entry.actor} quiet />
      {#if entry.zone}<span aria-hidden="true">·</span><a class="zone mono" href={zoneHref(entry.zone)}>{entry.zone}</a>{/if}
      <span aria-hidden="true">·</span><RelTime iso={entry.time} />
      {#if entry.teams?.length}<span aria-hidden="true">·</span><span>{t('as {teams}', { teams: entry.teams.join(', ') })}</span>{/if}
    </div>
  </div>

  <div class="side">
    {#if revertable(entry)}
      <button class="btn undo" type="button" onclick={revert} disabled={busy} title={t('Stages the inverse change in the zone, for the usual review before it is applied')}>
        <Icon name="undo" size={14} />{busy ? t('Loading…') : t('Revert the change')}
      </button>
    {/if}
    {#if drift}
      <span class="pill drift">{t('Detected')}</span>
    {:else}
      <span class="pill {entry.decision}">{#if applied}<i class="dot" aria-hidden="true"></i>{/if}{decisionLabel[entry.decision]}</span>
    {/if}
  </div>

  {#if changes.length}
    <div class="changes">
      {#each changes as c, i (i)}
        <ChangeDiff change={c} zone={entry.zone} {applied} />
      {/each}
    </div>
  {/if}

  {#if entry.reason}
    <p class="reason"><span class="code mono">{entry.reason}</span> {reasonLabel(entry.reason)}</p>
  {/if}
  {#if revertError}<p class="reason error" role="alert">{revertError}</p>{/if}

  <details class="ids">
    <summary>{t('Details')}</summary>
    <dl>
      <dt>{t('Identity')}</dt><dd><CopyText text={entry.actor.subject} label={t('subject')} /></dd>
      <dt>{t('Request')}</dt><dd><CopyText text={entry.request_id} label={t('request id')} /></dd>
      {#if entry.snapshot_id}<dt>{t('Snapshot before')}</dt><dd><CopyText text={entry.snapshot_id} label={t('provider snapshot id')} /></dd>{/if}
      {#if entry.action !== actionLabel(entry.action)}<dt>{t('Action')}</dt><dd class="mono">{entry.action}</dd>{/if}
    </dl>
  </details>
</article>

<style>
  .row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: var(--s2) var(--s4);
    padding: var(--s4) var(--s6);
    border-top: 1px solid var(--rule-soft);
  }
  .main {
    min-width: 0;
  }
  .what {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--s2);
    font-weight: 600;
    min-width: 0;
  }
  .tchip {
    min-width: 52px;
    padding: 2px 8px;
    border-radius: var(--r-sm);
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
    font-size: 11.5px;
    font-weight: 600;
    text-align: center;
  }
  .kind {
    padding: 2px 9px;
    border-radius: 999px;
    background: var(--well);
    color: var(--ink-3);
    font-size: 12px;
    font-weight: 500;
  }
  .meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--s1) var(--s2);
    margin-top: var(--s1);
    color: var(--ink-3);
    font-size: 12.5px;
  }
  .zone {
    color: inherit;
    text-decoration: none;
  }
  .zone:hover {
    color: var(--seal-ink);
  }
  .side {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: var(--s2);
    align-self: start;
  }
  .btn.undo {
    height: 30px;
    gap: 6px;
    border-radius: 999px;
    padding: 0 14px 0 12px;
  }
  .btn.undo:hover:not(:disabled) {
    border-color: var(--accent);
    color: var(--accent);
  }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
  }
  .pill.allow {
    background: var(--stamp-wash);
    color: var(--stamp);
  }
  .pill.deny {
    background: var(--brass-wash);
    color: var(--brass);
  }
  .pill.drift {
    background: var(--wax-wash);
    color: var(--wax);
  }
  .pill.error {
    background: var(--wax-wash);
    color: var(--wax);
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: currentColor;
  }
  .changes,
  .reason,
  .ids {
    grid-column: 1 / -1;
  }
  .changes {
    display: grid;
    gap: var(--s3);
  }
  .reason {
    color: var(--ink-2);
  }
  .error .reason,
  .reason.error {
    padding: var(--s2) var(--s3);
    border-radius: var(--r-sm);
    background: var(--wax-wash);
    color: var(--wax);
  }
  .code {
    font-size: 12px;
    padding: 0 6px;
    border-radius: var(--r-sm);
    background: var(--rule-soft);
    margin-right: 4px;
  }
  .ids {
    font-size: 12px;
    color: var(--ink-4);
  }
  .ids summary {
    width: max-content;
    cursor: pointer;
  }
  .ids summary:hover {
    color: var(--ink-2);
  }
  .ids dl {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
    gap: 2px var(--s3);
    margin: var(--s1) 0 0;
    align-items: center;
  }
  .ids dd {
    margin: 0;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  @media (max-width: 640px) {
    .row {
      grid-template-columns: minmax(0, 1fr);
      padding: var(--s4);
    }
    .side {
      justify-content: flex-start;
    }
  }
</style>
