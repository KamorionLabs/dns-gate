<script lang="ts">
  import { untrack } from 'svelte';
  import type { RRset } from '../../lib/types';
  import { TTL_PRESETS, checkDraft, draftFromRRset, draftValues, emptyValue, parseValue, typeSpecs, type Neighbour, type RecordDraft } from '../../lib/records';
  import type { StagedChange } from '../../lib/staging';
  import { ttl as fmtTTL } from '../../lib/format';
  import Icon from '../Icon.svelte';
  import { t } from '../../lib/i18n';

  // Kamorion layout: a record set edited in its own table row, the way DNS consoles such as Cloudflare do it.
  let {
    zone,
    rr,
    staged,
    existing,
    onstage,
    ondelete,
    ondetails,
    onclose,
  }: {
    zone: string;
    rr: RRset;
    /** What is already staged for it: the edit starts from there. */
    staged?: StagedChange;
    /** Every record set of the zone after the staged changes. */
    existing: Neighbour[];
    onstage: (c: StagedChange) => void;
    ondelete?: () => void;
    ondetails: () => void;
    onclose: () => void;
  } = $props();

  const seed = untrack(() => ({ rr, staged }));
  function initial(): RecordDraft {
    const d = draftFromRRset(seed.rr);
    const s = seed.staged;
    if (s && s.kind === 'update') return { ...d, ttl: s.ttl ?? d.ttl, values: (s.values ?? []).map((v) => parseValue(d.type, v)) };
    return d;
  }
  let draft = $state<RecordDraft>(initial());
  let tried = $state(false);
  let customTTL = $state(!TTL_PRESETS.some((p) => p.seconds === untrack(() => draft.ttl)));

  const spec = $derived(typeSpecs[draft.type]);
  const check = $derived(checkDraft(draft, zone, existing, { host: draft.host, type: draft.type }));
  const err = (i: number, k: string) => (tried ? check.values[i]?.[k] : undefined);

  function onTTL(v: string) {
    customTTL = v === 'custom';
    if (!customTTL) draft.ttl = Number(v);
  }

  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (!check.ok) return;
    onstage({ kind: 'update', host: seed.rr.host, type: draft.type, ttl: draft.ttl, values: draftValues(draft), before: seed.rr });
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'Escape') onclose();
  }
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<form class="kedit" onsubmit={save} onkeydown={key} novalidate aria-label={t('Edit {host} {type}', { host: rr.host, type: rr.type })}>
  <div class="grid">
    <div class="f type">
      <span class="lbl">{t('Type')}</span>
      <span class="tchip mono">{draft.type}</span>
    </div>
    <div class="f name">
      <span class="lbl">{t('Name')}</span>
      <span class="mono fixed" title={t('To rename, delete it and add a new one.')}>{rr.host === '@' ? zone : `${rr.host}.${zone}`}</span>
    </div>
    <fieldset class="f content">
      <legend class="lbl">{t('Content')}</legend>
      {#each draft.values as v, i (i)}
        <div class="vrow" style:--cols={spec.fields.map((f) => (f.narrow ? '84px' : 'minmax(0, 1fr)')).join(' ')}>
          {#each spec.fields as f, j (f.key)}
            <label class="vf">
              {#if spec.fields.length > 1}<span class="sub">{t(f.label)}</span>{/if}
              {#if f.options}
                <select bind:value={v[f.key]} aria-label={t(f.label)}>{#each f.options as o (o)}<option value={o}>{o}</option>{/each}</select>
              {:else}
                <!-- svelte-ignore a11y_autofocus -->
                <input class="mono" bind:value={v[f.key]} placeholder={f.placeholder} autocomplete="off" spellcheck="false" aria-label={t(f.label)} aria-invalid={!!err(i, f.key)} autofocus={i === 0 && j === spec.fields.length - 1} />
              {/if}
              {#if err(i, f.key)}<span class="err">{err(i, f.key)}</span>{/if}
            </label>
          {/each}
          {#if draft.values.length > 1}
            <button class="btn quiet icon" type="button" title={t('Remove')} aria-label={t('Remove this {noun}', { noun: t(spec.noun) })} onclick={() => draft.values.splice(i, 1)}><Icon name="x" size={14} /></button>
          {/if}
        </div>
        {#if err(i, '_')}<span class="err">{err(i, '_')}</span>{/if}
      {/each}
      {#if !spec.single}
        <button class="add" type="button" onclick={() => draft.values.push(emptyValue(draft.type))}><Icon name="plus" size={12} />{t('Add another {noun}', { noun: t(spec.noun) })}</button>
      {/if}
    </fieldset>
    <div class="f ttl">
      <label class="lbl" for="ke-ttl-{rr.host}-{rr.type}">TTL</label>
      <select id="ke-ttl-{rr.host}-{rr.type}" value={customTTL ? 'custom' : String(draft.ttl)} onchange={(e) => onTTL(e.currentTarget.value)}>
        {#each TTL_PRESETS as p (p.seconds)}<option value={String(p.seconds)}>{t(p.label)}</option>{/each}
        <option value="custom">{t('Other…')}</option>
      </select>
      {#if customTTL}
        <input type="number" min="1" max="604800" bind:value={draft.ttl} aria-label={t('TTL in seconds')} title={fmtTTL(draft.ttl || 0)} />
      {/if}
      {#if tried && check.ttl}<span class="err">{check.ttl}</span>{/if}
    </div>
  </div>

  {#if tried && check.form.length}
    <div class="problems" role="alert">{#each check.form as f (f)}<p><Icon name="alert" size={13} /> {f}</p>{/each}</div>
  {/if}

  <div class="foot">
    <div class="left">
      {#if ondelete}<button class="btn quiet danger" type="button" onclick={ondelete}><Icon name="trash" size={14} />{t('Delete')}</button>{/if}
      <button class="link" type="button" onclick={ondetails}>{t('History, propagation and more')}</button>
    </div>
    <div class="right">
      <span class="note">{t('Nothing is written yet: changes are reviewed together, then applied.')}</span>
      <button class="btn quiet" type="button" onclick={onclose}>{t('Cancel')}</button>
      <button class="btn primary" type="submit">{t('Save')}</button>
    </div>
  </div>
</form>

<style>
  .kedit {
    display: grid;
    gap: 14px;
    padding: 16px 18px 14px;
    border-top: 1px solid var(--rule);
    background: var(--paper-2, var(--paper));
    cursor: default;
  }
  .grid {
    display: grid;
    grid-template-columns: 90px minmax(140px, 1fr) minmax(0, 2fr) 150px;
    gap: 14px;
    align-items: start;
  }
  .f {
    display: grid;
    gap: 6px;
    min-width: 0;
    margin: 0;
    padding: 0;
    border: 0;
  }
  .lbl {
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--ink-3);
    padding: 0;
  }
  .sub {
    font-size: 11px;
    color: var(--ink-3);
  }
  .tchip {
    justify-self: start;
    padding: 4px 8px;
    border-radius: 6px;
    background: var(--paper-3, var(--rule));
    font-size: 12px;
    font-weight: 600;
  }
  .fixed {
    padding: 7px 0;
    overflow-wrap: anywhere;
    color: var(--ink-2);
  }
  .vrow {
    display: grid;
    grid-template-columns: var(--cols) auto;
    gap: 8px;
    align-items: end;
  }
  .vf {
    display: grid;
    gap: 4px;
    min-width: 0;
  }
  input,
  select {
    width: 100%;
    min-width: 0;
    padding: 7px 10px;
    border: 1px solid var(--rule);
    border-radius: 8px;
    background: var(--paper);
    color: var(--ink);
    font: inherit;
    font-size: 13px;
  }
  input:focus,
  select:focus {
    outline: 2px solid var(--accent, var(--seal-ink));
    outline-offset: -1px;
  }
  input[aria-invalid='true'] {
    border-color: var(--danger, #d4534c);
  }
  .add {
    justify-self: start;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 0;
    border: 0;
    background: none;
    color: var(--accent, var(--seal-ink));
    font-size: 12px;
    cursor: pointer;
  }
  .err {
    color: var(--danger, #d4534c);
    font-size: 12px;
  }
  .problems p {
    display: flex;
    gap: 6px;
    align-items: center;
    color: var(--danger, #d4534c);
    font-size: 12.5px;
  }
  .foot {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    justify-content: space-between;
  }
  .left,
  .right {
    display: flex;
    gap: 10px;
    align-items: center;
  }
  .btn.primary {
    background: var(--seal-ink);
    color: var(--sheet);
    border-color: transparent;
  }
  .danger {
    color: var(--danger, #d4534c);
  }
  .link {
    border: 0;
    background: none;
    padding: 0;
    color: var(--ink-3);
    font-size: 12.5px;
    text-decoration: underline;
    cursor: pointer;
  }
  .note {
    color: var(--ink-3);
    font-size: 12px;
  }
  @media (max-width: 900px) {
    .grid {
      grid-template-columns: 1fr 1fr;
    }
    .content {
      grid-column: 1 / -1;
    }
  }
</style>
