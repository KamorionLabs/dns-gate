<script lang="ts">
  import Icon from './Icon.svelte';
  import { t } from '../lib/i18n';

  export interface MenuItem {
    label: string;
    /** A link, or an action run on click. */
    href?: string;
    onclick?: () => void;
    danger?: boolean;
    disabled?: boolean;
    /** Why the item is disabled, shown as its title. */
    hint?: string;
  }

  let { items, label = t('Actions') }: { items: MenuItem[]; label?: string } = $props();
  let open = $state(false);
  let root: HTMLElement | undefined = $state();

  function pick(it: MenuItem) {
    open = false;
    it.onclick?.();
  }
  function outside(e: MouseEvent) {
    if (open && root && !root.contains(e.target as Node)) open = false;
  }
</script>

<svelte:window onclick={outside} onkeydown={(e) => open && e.key === 'Escape' && (open = false)} />

<div class="kebab" bind:this={root}>
  <button class="btn quiet icon" type="button" aria-label={label} aria-haspopup="menu" aria-expanded={open} onclick={() => (open = !open)}>
    <Icon name="dots" />
  </button>
  {#if open}
    <div class="pop" role="menu">
      {#each items as it (it.label)}
        {#if it.href && !it.disabled}
          <a role="menuitem" class:danger={it.danger} href={it.href} onclick={() => (open = false)}>{it.label}</a>
        {:else}
          <button role="menuitem" type="button" class:danger={it.danger} disabled={it.disabled} title={it.hint} onclick={() => pick(it)}>{it.label}</button>
        {/if}
      {/each}
    </div>
  {/if}
</div>

<style>
  .kebab {
    position: relative;
    display: inline-block;
  }
  .pop {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    z-index: 20;
    min-width: 200px;
    padding: var(--s1);
    background: var(--sheet-raised);
    border: 1px solid var(--rule);
    border-radius: var(--r-md);
    box-shadow: var(--lift);
    display: flex;
    flex-direction: column;
  }
  .pop a,
  .pop button {
    all: unset;
    box-sizing: border-box;
    padding: 7px var(--s3);
    border-radius: var(--r-sm);
    color: var(--ink);
    cursor: pointer;
    white-space: nowrap;
    text-align: left;
  }
  .pop a:hover,
  .pop button:hover:not(:disabled),
  .pop a:focus-visible,
  .pop button:focus-visible {
    background: var(--well);
  }
  .pop .danger {
    color: var(--wax);
  }
  .pop button:disabled {
    color: var(--ink-4);
    cursor: not-allowed;
  }
</style>
