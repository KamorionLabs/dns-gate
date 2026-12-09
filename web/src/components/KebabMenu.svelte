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
  let pop: HTMLElement | undefined = $state();
  // Fixed position from the trigger, so no scrolling or clipping ancestor (a table card) cuts the menu.
  let place = $state('');

  function pick(it: MenuItem) {
    if (it.disabled) return;
    open = false;
    it.onclick?.();
  }
  function outside(e: MouseEvent) {
    if (open && root && !root.contains(e.target as Node)) open = false;
  }

  // Below the trigger, or above it when the viewport has no room below.
  $effect(() => {
    if (!open || !root || !pop) return;
    const r = root.getBoundingClientRect();
    const h = pop.offsetHeight;
    const right = `right: ${Math.max(4, innerWidth - r.right)}px;`;
    const up = innerHeight - r.bottom < h + 8 && r.top > innerHeight - r.bottom;
    place = right + (up ? `bottom: ${innerHeight - r.top + 4}px;` : `top: ${r.bottom + 4}px;`);
    // A fixed menu would drift from its trigger: close it on any scroll or resize.
    const close = () => (open = false);
    addEventListener('scroll', close, true);
    addEventListener('resize', close);
    return () => {
      removeEventListener('scroll', close, true);
      removeEventListener('resize', close);
    };
  });
</script>

<svelte:window onclick={outside} onkeydown={(e) => open && e.key === 'Escape' && (open = false)} />

<div class="kebab" bind:this={root}>
  <button class="btn quiet icon" type="button" aria-label={label} aria-haspopup="menu" aria-expanded={open} onclick={() => ((place = ''), (open = !open))}>
    <Icon name="dots" />
  </button>
  {#if open}
    <div class="pop" class:measuring={!place} role="menu" bind:this={pop} style={place}>
      {#each items as it (it.label)}
        {#if it.href && !it.disabled}
          <a role="menuitem" class:danger={it.danger} href={it.href} onclick={() => (open = false)}>{it.label}</a>
        {:else}
          <!-- Disabled items stay focusable so the reason is read by keyboard and screen reader users. -->
          <button role="menuitem" type="button" class:danger={it.danger} class:off={it.disabled} aria-disabled={it.disabled ? 'true' : undefined} onclick={() => pick(it)}>
            {it.label}
            {#if it.disabled && it.hint}<span class="why">{it.hint}</span>{/if}
          </button>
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
    position: fixed;
    z-index: 60;
    min-width: 200px;
    padding: var(--s1);
    background: var(--sheet-raised);
    border: 1px solid var(--rule);
    border-radius: var(--r-md);
    box-shadow: var(--lift);
    display: flex;
    flex-direction: column;
  }
  /* First frame: measured off screen, then placed. */
  .pop.measuring {
    top: 0;
    left: 0;
    visibility: hidden;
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
  .pop button:hover:not(.off),
  .pop a:focus-visible,
  .pop button:focus-visible {
    background: var(--well);
  }
  .pop .danger {
    color: var(--wax);
  }
  .pop .off {
    color: var(--ink-4);
    cursor: not-allowed;
  }
  .why {
    display: block;
    max-width: 260px;
    white-space: normal;
    font-size: 11.5px;
    color: var(--ink-3);
  }
</style>
