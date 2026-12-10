<script lang="ts">
  import type { AuditEntry, ChangeOp } from '../../lib/types';
  import { actionLabel, reasonLabel } from '../../lib/labels';
  import { ttl as fmtTTL } from '../../lib/format';
  import { identityLabel } from '../../lib/identity';
  import { isDrift, mergeTypeChanges } from '../../lib/journal';
  import { router, zoneHref } from '../../lib/router.svelte';
  import { typeLabel } from '../../lib/forwards';
  import { api } from '../../lib/api';
  import { saveStaged, takeStaged } from '../../lib/stagedDraft';
  import { inverse, mergeStaged, revertable } from './revert';
  import { diffLine, fullName } from './diffline';
  import Icon from '../Icon.svelte';
  import InfoTip from '../kzone/InfoTip.svelte';
  import { t } from '../../lib/i18n';

  // One journal entry in the Kamorion look: what, who and when, the change, and its outcome.
  let { entry }: { entry: AuditEntry } = $props();
  // The kind chip: what happened to the record, as the mockup names it.
  const kindLabel: Record<ChangeOp, string> = {
    create: 'Addition',
    update: 'Modification',
    delete: 'Deletion',
    adopt: 'Adoption',
    transfer: 'Transfer',
    taint: 'Change outside the gate',
    expire: 'Expiry',
  };
  const MAX = 3;
  const DRIFT_HELP =
    'This record was changed directly at the DNS provider (the AWS console, another tool), without going through the gate. The gate found it during its periodic check and blocks writes on it until an administrator adopts it again.';
  const applied = $derived(entry.decision === 'allow');
  // A detected drift is recorded as allowed, but the gate wrote nothing.
  const drift = $derived(isDrift(entry));
  const changes = $derived(mergeTypeChanges(entry.changes ?? []));
  const single = $derived(changes.length === 1 ? changes[0] : undefined);
  const ops = $derived([...new Set(changes.map((c) => c.op))]);
  const kind = $derived(ops.length === 1 ? t(kindLabel[ops[0]!]) : '');
  const who = $derived(identityLabel(entry.actor));
  const zone = $derived(entry.zone ?? '');
  const at = $derived(new Date(entry.time).toLocaleString(undefined, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }));
  const status = $derived(drift ? 'drift' : entry.decision);
  const statusText = $derived(drift ? t('Detected') : applied ? t('Applied') : entry.decision === 'deny' ? t('Refused') : t('Failure'));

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

<article class="row {status}">
  <div class="main">
    <div class="what">
      {#if single}
        <span class="tchip {single.type.toUpperCase()}">{typeLabel(single.type)}</span>
        <a class="name" href={zone ? zoneHref(zone) : undefined}>{fullName(single.host, zone)}</a>
      {:else}
        <span>{actionLabel(entry.action)}</span>
        {#if zone}<a class="name zone" href={zoneHref(zone)}>{zone}</a>{/if}
      {/if}
      {#if kind}<span class="kind">{kind}{#if drift}<InfoTip label={t('What a change outside the gate is')} text={t(DRIFT_HELP)} />{/if}</span>{/if}
    </div>
    <!-- A drift is always found by the gate's own check: who adds nothing, the pill keeps when. -->
    {#if !drift}
      <div class="meta">
        <span title={who.full}>{who.label}</span>
        <span aria-hidden="true">·</span><time datetime={entry.time}>{at}</time>
      </div>
    {/if}
  </div>

  <div class="side">
    {#if revertable(entry)}
      <button class="btn undo" type="button" onclick={revert} disabled={busy} title={t('Stages the inverse change in the zone, for the usual review before it is applied')}>
        <Icon name="undo" size={14} />{busy ? t('Loading…') : t('Revert the change')}
      </button>
    {/if}
    <span class="pill {status}" title={drift ? t('Detected on {at}', { at }) : t('Request {id}', { id: entry.request_id })}>{#if applied && !drift}<i class="dot" aria-hidden="true"></i>{/if}{statusText}</span>
  </div>

  {#if changes.length}
    <div class="diff">
      {#each changes.slice(0, MAX) as c, i (i)}
        {@const parts = diffLine(c, MAX)}
        {#if parts.length}
          <div>
            {#if !single}<span class="on">{typeLabel(c.type)} {fullName(c.host, zone)}</span>{/if}
            {#each parts as p, j (j)}
              {#if p.k === 'ttl'}<span>{t('TTL: {from} → {to}', { from: fmtTTL(Number(p.from)), to: fmtTTL(Number(p.to)) })}</span>
              {:else if p.k === 'type'}<span>{t('type: {from} → {to}', { from: p.from, to: p.to })}</span>
              {:else if p.k === 'add'}<span class="add">+ {p.v}</span>
              {:else if p.k === 'del'}<span class="del">− {p.v}</span>
              {:else if p.k === 'more'}<span class="on">{t('+ {n} more', { n: p.n })}</span>{/if}
            {/each}
          </div>
        {/if}
      {/each}
      {#if changes.length > MAX}<div class="on">{t('+ {n} more changes', { n: changes.length - MAX })}</div>{/if}
    </div>
  {/if}

  <!-- A drift is not a failure: its chip and status pill already say it. -->
  {#if entry.reason && !drift}
    <p class="reason box"><span class="mono">{entry.reason}</span> {reasonLabel(entry.reason)}</p>
  {/if}
  {#if revertError}<p class="reason box" role="alert">{revertError}</p>{/if}
</article>

<style>
  .row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    gap: 4px var(--s4);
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
  .name {
    color: var(--ink);
    text-decoration: none;
    overflow-wrap: anywhere;
  }
  a.name:hover {
    color: var(--accent);
  }
  .tchip {
    display: inline-block;
    min-width: 52px;
    padding: 3px 8px;
    border-radius: 8px;
    background: var(--well);
    color: var(--ink-2);
    font-family: var(--font-record);
    font-size: 11.5px;
    font-weight: 600;
    text-align: center;
  }
  .tchip.A,
  .tchip.AAAA {
    background: #e6eef8;
    color: #03325e;
  }
  .tchip.CNAME {
    background: #e2f3f5;
    color: #03707c;
  }
  .tchip.MX {
    background: #efeafb;
    color: #5b3cc4;
  }
  .tchip.TXT {
    background: #f1f2f4;
    color: #4a5263;
  }
  :global(:root[data-theme='dark']) .tchip.A,
  :global(:root[data-theme='dark']) .tchip.AAAA {
    background: #16283d;
    color: #8fb8e6;
  }
  :global(:root[data-theme='dark']) .tchip.CNAME {
    background: #0e2a30;
    color: #6fd3de;
  }
  :global(:root[data-theme='dark']) .tchip.MX {
    background: #241d3d;
    color: #b7a6ff;
  }
  :global(:root[data-theme='dark']) .tchip.TXT {
    background: #1c2632;
    color: #aab3c2;
  }
  .kind {
    display: inline-flex;
    align-items: center;
    gap: 4px;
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
    gap: var(--s1) 6px;
    margin-top: 4px;
    color: var(--ink-3);
    font-size: 12.5px;
  }
  .side {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: var(--s2);
  }
  .btn.undo {
    height: 38px;
    gap: 6px;
    border: 1px solid var(--rule-strong);
    border-radius: 999px;
    padding: 0 14px 0 12px;
    background: var(--sheet);
    color: var(--ink-2);
  }
  .btn.undo:hover:not(:disabled) {
    border-color: var(--accent);
    color: var(--accent);
    background: var(--seal-ink-wash);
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
  .pill.drift,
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
  .diff,
  .reason {
    grid-column: 1 / -1;
  }
  .diff {
    display: grid;
    gap: 2px;
    font-family: var(--font-record);
    font-size: 12px;
    color: var(--ink-2);
  }
  .diff div {
    display: flex;
    flex-wrap: wrap;
    gap: 0 var(--s3);
    min-width: 0;
  }
  .diff span {
    overflow-wrap: anywhere;
  }
  .on {
    color: var(--ink-3);
  }
  .add {
    color: var(--stamp);
  }
  .del {
    color: var(--wax);
    text-decoration: line-through;
    opacity: 0.8;
  }
  .box {
    margin-top: 6px;
    padding: 10px 14px;
    border-radius: var(--r-sm);
    background: var(--wax-wash);
    color: var(--wax);
    font-size: 13px;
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
