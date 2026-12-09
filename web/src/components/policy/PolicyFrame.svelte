<script lang="ts">
  import type { Snippet } from 'svelte';
  import { policyState, forbidden } from '../../lib/policy.svelte';
  import PolicyNav from './PolicyNav.svelte';
  import { humanDuration } from '../../lib/duration';
  import type { EffectivePolicy } from '../../lib/types';
  import { t } from '../../lib/i18n';

  let { tab, title, children }: { tab: string; title: string; children: Snippet<[EffectivePolicy]> } = $props();

  $effect(() => {
    policyState.load();
  });

  const p = $derived(policyState.data);
  const s = $derived(p?.settings);
</script>

<header class="head">
  <p class="eyebrow">{t('Policy')}</p>
  <h1>{title}</h1>
  {#if s}
    <p class="meta">
      {#if !s.editable}{t('Managed layer disabled: the policy comes from the configuration file only.')}
      {:else}
        {s.require_approval ? t('Every revision needs approval by another policy approver') : t('Revisions can be activated by their author')}
        · {s.require_amr?.length
          ? t('edits need a sign-in within the last {duration} with {methods}', { duration: humanDuration(s.edit_max_age), methods: s.require_amr.join(', ').toUpperCase() })
          : t('edits need a sign-in within the last {duration}', { duration: humanDuration(s.edit_max_age) })}
      {/if}
    </p>
  {/if}
</header>

{#if policyState.error}
  <div class="empty">
    {#if forbidden(policyState.error)}
      <strong>{t('You cannot read the policy')}</strong>{t('Ask a policy administrator for the policy.read action.')}
    {:else}
      <strong>{t('The policy could not be loaded')}</strong>{policyState.error.message}
    {/if}
  </div>
{:else if p}
  {#if p.load_error}
    <p class="loaderr" role="alert">
      {t('This gate does not serve the active managed revision: its last policy refresh failed ({error}). Requests are decided by the policy it loaded before; check the gate logs.', { error: p.load_error })}
    </p>
  {/if}
  <PolicyNav active={tab} canPropose={p.me.can_propose && p.settings.editable} pending={policyState.pending} />
  {@render children(p)}
{:else}
  <div class="skeleton bar"></div>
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
  }
  .bar {
    height: 120px;
  }
  .loaderr {
    margin-bottom: var(--s4);
    padding: var(--s3) var(--s4);
    border-radius: var(--r-md);
    background: var(--wax-wash);
    color: var(--wax);
  }
</style>
