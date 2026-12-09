<script lang="ts">
  import type { Status } from '../lib/types';
  import { statusHelp, statusLabel } from '../lib/labels';
  import { t } from '../lib/i18n';
  import Seal from './Seal.svelte';
  import InfoTip from './kzone/InfoTip.svelte';
  // tip: the help shows in an (i) tooltip, reachable by keyboard, instead of the title.
  let { status, tip = false }: { status: Status; tip?: boolean } = $props();
</script>

<span class="badge {status}" title={tip ? undefined : statusHelp[status]}>
  <Seal {status} size={13} />
  {statusLabel[status]}
  {#if tip}<InfoTip text={statusHelp[status]} label={t('About the status {status}', { status: statusLabel[status] })} />{/if}
</span>

<style>
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 22px;
    padding: 0 8px 0 6px;
    border-radius: 11px;
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
  }
  .managed {
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
  }
  .pending {
    background: var(--brass-wash);
    color: var(--brass);
  }
  .tainted,
  .missing {
    background: var(--wax-wash);
    color: var(--wax);
  }
  .foreign {
    background: transparent;
    color: var(--ink-3);
    box-shadow: inset 0 0 0 1px var(--rule);
  }
</style>
