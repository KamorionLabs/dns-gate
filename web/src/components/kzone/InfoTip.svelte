<script lang="ts">
  import Icon from '../Icon.svelte';

  // An (i) button whose text shows on hover and on keyboard focus. The box is
  // fixed to the viewport so table cells that clip their content do not cut it.
  let { text, label }: { text: string; label: string } = $props();
  const id = $props.id();
  let open = $state(false);
  let btn: HTMLButtonElement | undefined = $state();
  let pos = $state<{ left: number; top?: number; bottom?: number }>({ left: 0 });

  function show() {
    if (!btn) return;
    const r = btn.getBoundingClientRect();
    const left = Math.max(8, Math.min(window.innerWidth - 288, r.left - 8));
    // below the button, or above it near the bottom of the window
    pos = r.bottom + 140 > window.innerHeight ? { left, bottom: window.innerHeight - r.top + 6 } : { left, top: r.bottom + 6 };
    open = true;
  }
  const hide = () => (open = false);
  $effect(() => {
    if (!open) return;
    window.addEventListener('scroll', hide, true);
    return () => window.removeEventListener('scroll', hide, true);
  });
</script>

<button
  bind:this={btn}
  class="infotip"
  type="button"
  aria-label={label}
  aria-describedby={id}
  onmouseenter={show}
  onmouseleave={hide}
  onfocus={show}
  onblur={hide}
  onkeydown={(e) => e.key === 'Escape' && hide()}
  onclick={show}
>
  <Icon name="info" size={13} />
</button>
<span {id} role="tooltip" class="box" class:show={open} style:left="{pos.left}px" style:top={pos.top === undefined ? undefined : `${pos.top}px`} style:bottom={pos.bottom === undefined ? undefined : `${pos.bottom}px`}>{text}</span>

<style>
  .infotip {
    display: inline-grid;
    place-items: center;
    width: 18px;
    height: 18px;
    margin: -2px -4px -2px 0;
    padding: 0;
    border: 0;
    border-radius: 50%;
    background: none;
    color: inherit;
    opacity: 0.7;
    cursor: help;
  }
  .infotip:hover,
  .infotip:focus-visible {
    opacity: 1;
  }
  .box {
    display: none;
    position: fixed;
    z-index: 40;
    max-width: 280px;
    padding: 10px 12px;
    border-radius: var(--r-md);
    background: #0d1b2b;
    color: #e8eef5;
    font-size: 12.5px;
    font-weight: 400;
    line-height: 1.45;
    white-space: normal;
    text-align: left;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.25);
    pointer-events: none;
  }
  .box.show {
    display: block;
  }
</style>
