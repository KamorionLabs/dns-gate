<script lang="ts">
  import { untrack } from 'svelte';
  import type { EffectivePolicy, TeamInfo } from '../../lib/types';
  import { proposeTeam, logoDataURL, TEAM_NAME } from '../../lib/teamEdit';
  import { teamBlurb, teamLabel } from '../../lib/teamLabel';
  import { proposalHref } from '../../lib/router.svelte';
  import SidePanel from '../SidePanel.svelte';
  import TeamLogo from './TeamLogo.svelte';
  import { t } from '../../lib/i18n';

  // Creates a team, or changes how one shows (name, logo, description).
  // Either way it is a policy proposal, reviewed then activated like any other.
  let { policy, team, taken, onclose }: { policy: EffectivePolicy; team?: TeamInfo; taken: string[]; onclose: () => void } = $props();

  // The panel is opened for one team and closed after: its fields start from that team once.
  const start = untrack(() => team);
  const isNew = !start;
  let name = $state(start?.name ?? '');
  let label = $state(start ? teamLabel(start) : '');
  let description = $state(start ? (teamBlurb(start) ?? '') : '');
  let logo = $state(start?.logo ?? '');
  let groups = $state<string[]>([]);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let errors = $state<{ path: string; message: string }[]>([]);
  let picker: HTMLInputElement;

  const allGroups = $derived([...new Set([...Object.keys(policy.base.document.groups), ...Object.keys(policy.managed?.groups ?? {})])].sort());
  const nameError = $derived(
    !isNew || !name ? '' : !TEAM_NAME.test(name) ? t('Lowercase letters, digits and dashes only.') : taken.includes(name) ? t('A team already has this name.') : '',
  );

  async function pick(e: Event & { currentTarget: HTMLInputElement }) {
    const f = e.currentTarget.files?.[0];
    e.currentTarget.value = '';
    if (!f) return;
    try {
      logo = await logoDataURL(f);
    } catch {
      error = t('This image could not be read: pick a PNG, JPEG or WebP file.');
    }
  }

  async function submit(ev: SubmitEvent) {
    ev.preventDefault();
    if (isNew && (!name || nameError)) return;
    busy = true;
    error = null;
    errors = [];
    const r = await proposeTeam(policy, { name, isNew, look: { label, description, logo }, groups });
    busy = false;
    if (r.id) window.location.hash = proposalHref(r.id);
    else if (r.error) {
      error = r.error;
      errors = r.errors ?? [];
    }
  }
</script>

<SidePanel title={isNew ? t('New team') : t('Edit team {name}', { name: teamLabel(start!) })} {onclose} width={480}>
  <form class="form" onsubmit={submit}>
    <p class="hint">{t('The change becomes a policy revision: it applies once reviewed and activated, and the journal keeps it.')}</p>

    {#if isNew}
      <label class="fld">
        <span class="lbl">{t('Identifier')}</span>
        <input class="in mono" bind:value={name} required placeholder="homebox-web" autocomplete="off" aria-invalid={!!nameError} />
        <span class="hint">{nameError || t('Used by the policy and the API; it cannot change later.')}</span>
      </label>
    {/if}

    <label class="fld">
      <span class="lbl">{t('Display name')}</span>
      <input class="in" bind:value={label} maxlength="60" placeholder={isNew ? 'Homebox Web' : ''} />
    </label>

    <label class="fld">
      <span class="lbl">{t('Description')}</span>
      <textarea class="in" rows="3" bind:value={description} maxlength="500" placeholder={t('What the team looks after')}></textarea>
    </label>

    <div class="fld">
      <span class="lbl">{t('Logo')}</span>
      <div class="logo">
        <TeamLogo team={{ name: name || '?', label, logo }} size={56} />
        <button class="btn" type="button" onclick={() => picker.click()}>{logo ? t('Change the image') : t('Choose an image')}</button>
        {#if logo}<button class="btn quiet" type="button" onclick={() => (logo = '')}>{t('Remove')}</button>{/if}
        <input bind:this={picker} type="file" accept="image/png,image/jpeg,image/webp" hidden onchange={pick} />
      </div>
      <span class="hint">{t('PNG, JPEG or WebP; it is resized to a small square.')}</span>
    </div>

    {#if isNew}
      <fieldset class="fld">
        <legend class="lbl">{t('Members')}</legend>
        {#if allGroups.length}
          {#each allGroups as g (g)}
            <label class="check"><input type="checkbox" value={g} bind:group={groups} /><span class="mono">{g}</span></label>
          {/each}
          <span class="hint">{t('Groups of the policy. What the team may do comes from the roles bound to it, set in the policy.')}</span>
        {:else}
          <span class="hint">{t('The policy has no group yet: add members in the policy afterwards.')}</span>
        {/if}
      </fieldset>
    {/if}

    {#if error}
      <div class="fail" role="alert">
        <p>{error}</p>
        {#if errors.length}<ul>{#each errors as e, i (i)}<li><span class="mono">{e.path}</span> {e.message}</li>{/each}</ul>{/if}
      </div>
    {/if}

    <div class="actions">
      <button class="btn primary" type="submit" disabled={busy || (isNew && (!name || !!nameError))}>{busy ? t('Sending…') : t('Propose')}</button>
      <button class="btn quiet" type="button" onclick={onclose}>{t('Cancel')}</button>
    </div>
  </form>
</SidePanel>

<style>
  .form {
    display: grid;
    gap: var(--s5);
    padding: var(--s5);
  }
  .fld {
    display: grid;
    gap: 6px;
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;
  }
  .lbl {
    font-weight: 600;
    font-size: 13px;
    color: var(--ink-2);
    padding: 0;
  }
  .hint {
    margin: 0;
    font-size: 12px;
    color: var(--ink-3);
  }
  .in {
    width: 100%;
    padding: var(--s2);
    border: 1px solid var(--rule-strong);
    border-radius: var(--r-md);
    background: var(--sheet-raised);
    color: var(--ink);
    font: inherit;
  }
  .in.mono {
    font-family: var(--font-record);
  }
  .in[aria-invalid='true'] {
    border-color: var(--wax);
  }
  .logo {
    display: flex;
    align-items: center;
    gap: var(--s3);
  }
  .check {
    display: flex;
    align-items: center;
    gap: 8px;
    cursor: pointer;
  }
  .fail {
    color: var(--wax);
    font-size: 13px;
  }
  .fail ul {
    margin: 4px 0 0;
    padding-left: var(--s5);
  }
  .actions {
    display: flex;
    gap: var(--s2);
  }
  .btn.primary {
    background: var(--seal-ink);
    color: var(--sheet);
    border-color: transparent;
  }
</style>
