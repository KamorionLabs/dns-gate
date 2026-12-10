<script lang="ts">
  // A team's logo: the one set in the policy, the bundled Kamorion one, else its initials.
  let { team, size = 46 }: { team: { name: string; label?: string; logo?: string }; size?: number } = $props();

  const bundled: Record<string, string> = { kamorion: `${import.meta.env.BASE_URL}kamorion-logo.png` };
  const src = $derived(team.logo || bundled[team.name]);
  const initials = $derived(
    (team.label || team.name)
      .split(/[^\p{L}\p{N}]+/u)
      .filter(Boolean)
      .slice(0, 2)
      .map((w) => w[0])
      .join('')
      .toUpperCase() || '?',
  );
</script>

<span class="tlogo" style:--sz="{size}px" aria-hidden="true">{#if src}<img {src} alt="" />{:else}{initials}{/if}</span>

<style>
  .tlogo {
    flex: none;
    width: var(--sz);
    height: var(--sz);
    border-radius: calc(var(--sz) * 0.3);
    display: grid;
    place-items: center;
    overflow: hidden;
    background: var(--well);
    color: var(--seal-ink);
    font-weight: 700;
    font-size: calc(var(--sz) * 0.33);
  }
  .tlogo img {
    width: 70%;
    height: 70%;
    object-fit: contain;
  }
</style>
