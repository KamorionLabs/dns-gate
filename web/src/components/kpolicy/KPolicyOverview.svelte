<script lang="ts">
  import type { EffectivePolicy } from '../../lib/types';
  import { policyState, forbidden } from '../../lib/policy.svelte';
  import { policyHref, proposalHref } from '../../lib/router.svelte';
  import { exportURL } from '../../lib/api';
  import { audiencesOf, inZone, type Audience } from '../../lib/audience';
  import { rolesOf } from '../../lib/access';
  import { roleRights } from './roleRights';
  import KebabMenu from '../KebabMenu.svelte';
  import Icon from '../Icon.svelte';
  import { t } from '../../lib/i18n';

  // Kamorion layout of the policy overview: what each role can do, and who
  // holds which role. Every change opens the policy draft, so it becomes a
  // revision reviewed as in the ledger layout.
  $effect(() => {
    policyState.load();
  });

  const p = $derived(policyState.data);
  const rights = $derived(p ? roleRights(p) : null);
  const members = $derived(p ? audiencesOf(p).filter((a) => a.kind !== 'key') : []);

  const COMPARE = '\u0000compare';
  let sel = $state('');
  const cur = $derived(rights && (sel === COMPARE || rights.names.includes(sel)) ? sel : (rights?.names[0] ?? ''));

  // Member action that waits for an inline explanation before the draft opens.
  let pending = $state<{ id: string; kind: 'role' | 'zones' | 'remove' } | null>(null);

  function lockHint(p: EffectivePolicy): string | undefined {
    if (!p.settings.editable) return t('Managed layer disabled: the policy comes from the configuration file only.');
    if (!p.me.can_propose) return t('You are not allowed to propose policy revisions.');
  }

  // Bindings of the base layer or of a delegation are not changed through revisions.
  function layerHint(a: Audience): string | undefined {
    if (a.layers.includes('managed')) return undefined;
    return a.layers.includes('delegated')
      ? t('Set by a delegation: changed by its owner, not through revisions')
      : t('Configuration file');
  }

  // Bound in the configuration file only: changed through Git, explained once above the table.
  const fromFile = (a: Audience) => !a.layers.includes('managed') && !a.layers.includes('delegated');

  /** Managed zones the member cannot reach yet. */
  const unreached = (p: EffectivePolicy, a: Audience) => (p.base.zones ?? []).filter((z) => !inZone(a, z));

  // A revision only removes managed bindings: one also bound elsewhere would keep its access.
  function removeHint(a: Audience): string | undefined {
    if (!a.layers.includes('managed')) return layerHint(a);
    if (a.layers.some((l) => l !== 'managed')) return t('Also bound in the configuration file or by a delegation: a revision cannot remove it entirely');
  }

  function items(p: EffectivePolicy, a: Audience) {
    const lock = lockHint(p);
    const fixed = lock ?? layerHint(a);
    const gone = lock ?? removeHint(a);
    const ask = (kind: 'role' | 'zones' | 'remove') => () => (pending = { id: a.id, kind });
    // The editor has no prefill: each item first says what to do in the draft.
    // Opening zones only helps a member that misses some, and is not bound by the file alone.
    const open = !fromFile(a) && unreached(p, a).length > 0;
    return [
      { label: t('Change role'), disabled: !!fixed, hint: fixed, onclick: ask('role') },
      ...(open ? [{ label: t('Open zones'), disabled: !!lock, hint: lock, onclick: ask('zones') }] : []),
      { label: t('Remove'), danger: true, disabled: !!gone, hint: gone, onclick: ask('remove') },
    ];
  }

  function explain(p: EffectivePolicy, a: Audience, kind: 'role' | 'zones' | 'remove'): string {
    if (kind === 'role') return t('This opens a policy proposal: change the role of the bindings of {member} in the draft, and the change applies once the revision is reviewed.', { member: a.title });
    if (kind === 'zones')
      return t('{member} cannot reach {zones} yet. This opens a policy proposal: bind it to a role that covers them in the draft, and the change applies once the revision is reviewed.', {
        member: a.title,
        zones: unreached(p, a).join(', '),
      });
    return t('This opens a policy proposal that removes {member} from its roles: you remove its bindings in the draft, and the change applies once the revision is reviewed.', { member: a.title });
  }
  // Long lists: the first lines say enough, the rest behind "Show n more".
  const SHOWN = 5;
  let allCan = $state(false);
  let allCannot = $state(false);
  const canNow = $derived(rights?.can[cur] ?? []);
  const cannotNow = $derived(rights?.cannot[cur] ?? []);
</script>

<header class="head">
  <p class="eyebrow">{t('Gate policy')}</p>
  <div class="trow">
    <h1>{t('Members and rights')}</h1>
    {#if p}
      <nav class="links" aria-label={t('Policy')}>
        <a class="btn ghost" href={policyHref('proposals')}><Icon name="history" size={14} />{t('Revisions')}{#if policyState.pending > 0}<span class="count num">{policyState.pending}</span>{/if}</a>
        <a class="btn ghost" href={policyHref('simulate')}><Icon name="flask" size={14} />{t('Simulator')}</a>
        {#if p.active}
          <a class="btn ghost" href={proposalHref(p.active.id)}><Icon name="doc" size={14} /><span class="mono">{p.active.id}</span></a>
          <a class="btn ghost" href={exportURL(p.active.id)} download="{p.active.id}.yaml"><Icon name="download" size={14} />{t('Export YAML')}</a>
        {/if}
      </nav>
    {/if}
  </div>
  <p class="lead">{t('Roles come from the DNS Gate policy: it is versioned, and every change is a revision reviewed before it applies.')}</p>
</header>

{#if policyState.error}
  <div class="empty">
    {#if forbidden(policyState.error)}
      <strong>{t('You cannot read the policy')}</strong>{t('Ask a policy administrator for the policy.read action.')}
    {:else}
      <strong>{t('The policy could not be loaded')}</strong>{policyState.error.message}
    {/if}
  </div>
{:else if p && rights}
  {#if p.load_error}
    <p class="loaderr" role="alert">
      {t('This gate does not serve the active managed revision: its last policy refresh failed ({error}). Requests are decided by the policy it loaded before; check the gate logs.', { error: p.load_error })}
    </p>
  {/if}

  <section class="card">
    <div class="card-h">
      <div>
        <h2>{t('What each role can do')}</h2>
        <p class="sub">{t('Set by the DNS Gate policy, versioned and reviewed.')}</p>
        {#if cur !== COMPARE && rolesOf(p)[cur]?.description}<p class="sub">{rolesOf(p)[cur]?.description}</p>{/if}
      </div>
      {#if rights.names.length}
        <label class="field">
          <span class="sr-only">{t('Role')}</span>
          <select value={cur} onchange={(e) => ((sel = e.currentTarget.value), (allCan = allCannot = false))}>
            {#each rights.names as n (n)}<option value={n}>{n}</option>{/each}
            {#if rights.names.length > 1}<option value={COMPARE}>{t('Compare roles')}</option>{/if}
          </select>
          <span class="chev"><Icon name="chevron" size={12} /></span>
        </label>
      {/if}
    </div>
    <div class="card-b">
      {#if !rights.names.length}
        <p class="dim">{t('No role in the policy.')}</p>
      {:else if cur === COMPARE}
        <div class="tw">
          <table class="matrix">
            <thead><tr><th>{t('Action')}</th>{#each rights.names as n (n)}<th class="mono">{n}</th>{/each}</tr></thead>
            <tbody>
              {#each rights.rows as r (r.text)}
                <tr>
                  <td>{r.text}</td>
                  {#each r.by as yes, i (i)}
                    <td class="mk">{#if yes}<span class="rk y" title={t('Can')}><Icon name="check" size={12} /></span>{:else}<span class="rk n" title={t('Cannot')}><Icon name="x" size={12} /></span>{/if}</td>
                  {/each}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <div class="rcols">
          <div>
            <p class="tsec">{t('Can')}</p>
            {#each allCan ? canNow : canNow.slice(0, SHOWN) as s (s)}<p class="rl"><span class="rk y"><Icon name="check" size={12} /></span>{s}</p>{:else}<p class="rl muted">{t('Nothing')}</p>{/each}
            {#if canNow.length > SHOWN}<button class="linkish" type="button" onclick={() => (allCan = !allCan)}>{allCan ? t('Show less') : t('Show {n} more', { n: canNow.length - SHOWN })}</button>{/if}
          </div>
          <div>
            <p class="tsec">{t('Cannot')}</p>
            {#each allCannot ? cannotNow : cannotNow.slice(0, SHOWN) as s (s)}<p class="rl muted"><span class="rk n"><Icon name="x" size={12} /></span>{s}</p>{:else}<p class="rl muted">{t('Nothing another role can do')}</p>{/each}
            {#if cannotNow.length > SHOWN}<button class="linkish" type="button" onclick={() => (allCannot = !allCannot)}>{allCannot ? t('Show less') : t('Show {n} more', { n: cannotNow.length - SHOWN })}</button>{/if}
          </div>
        </div>
      {/if}
    </div>
  </section>

  <section class="card">
    <div class="card-h">
      <div>
        <h2>{t('Members')}</h2>
        <p class="sub">{lockHint(p) ?? t('Menu ⋯ to change a role, open zones or remove a member: the change becomes a revision, reviewed before it applies.')}</p>
        {#if members.some(fromFile)}<p class="sub">{t('Members marked “config” come from the configuration file: they change through Git and a redeploy.')}</p>{/if}
      </div>
    </div>
    {#if members.length}
      <div class="tw">
        <table>
          <thead><tr><th>{t('Member')}</th><th>{t('Role')}</th><th>{t('Team')}</th><th class="act"><span class="sr-only">{t('Actions')}</span></th></tr></thead>
          <tbody>
            {#each members as a (a.id)}
              <tr class:on={pending?.id === a.id}>
                <td>
                  <b>{a.title}</b>{#if fromFile(a)}<span class="cfg">{t('config')}</span>{/if}
                  <small>{a.subtitle}</small>
                </td>
                <td><div class="chips">{#each [...new Set(a.roles)] as r (r)}<span class="role mono" class:admin={/admin/i.test(r)}>{r}</span>{/each}</div></td>
                <td><div class="chips">{#each [...new Set(a.teams.filter(Boolean))] as tm (tm)}<span class="zchip mono">{tm}</span>{/each}</div></td>
                <td class="act"><KebabMenu items={items(p, a)} label={t('Actions on {member}', { member: a.title })} /></td>
              </tr>
              {#if pending?.id === a.id}
                <tr class="confirm" class:warn={pending.kind === 'remove'}>
                  <td colspan="4">
                    <div class="cbox" role="alert">
                      <p>{explain(p, a, pending.kind)}</p>
                      <span class="cact">
                        <button class="btn" type="button" onclick={() => (pending = null)}>{t('Cancel')}</button>
                        <a class="btn" class:danger={pending.kind === 'remove'} class:go={pending.kind !== 'remove'} href={policyHref('edit')}>{t('Continue')}</a>
                      </span>
                    </div>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="card-b dim">{t('No group or identity is bound to a role.')}</p>
    {/if}
  </section>
{:else}
  <div class="skeleton bar"></div>
{/if}

<style>
  .head {
    margin-bottom: var(--s6);
  }
  .trow {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: var(--s2) var(--s4);
  }
  .eyebrow {
    margin: 0 0 var(--s1);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--accent, var(--seal-ink));
  }
  h1 {
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.025em;
    color: var(--seal-ink);
  }
  .lead {
    margin-top: 6px;
    font-size: 14.5px;
    color: var(--ink-3);
    max-width: 760px;
  }
  .links {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s1);
  }
  .links a {
    text-decoration: none;
  }
  /* Small ghost buttons: transparent until hovered, all the same height. */
  .links .btn.ghost {
    height: 30px;
    padding: 0 10px;
    gap: 6px;
    border-radius: 8px;
    border-color: transparent;
    background: transparent;
    color: var(--ink-2);
    font-size: 12.5px;
  }
  .links .btn.ghost:hover {
    background: var(--seal-ink-wash);
    color: var(--accent, var(--seal-ink));
  }
  .count {
    min-width: 18px;
    height: 18px;
    padding: 0 5px;
    border-radius: 9px;
    background: var(--brass-wash);
    color: var(--brass);
    font-size: 11px;
    font-weight: 600;
    display: inline-grid;
    place-items: center;
  }
  .card {
    background: var(--sheet);
    border-radius: 16px;
    box-shadow: var(--lift);
    margin-bottom: 24px;
  }
  .card-h {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--s4);
    padding: 22px 24px 16px;
  }
  .card-b {
    padding: 0 24px 22px;
  }
  h2 {
    font-size: 16px;
    font-weight: 650;
  }
  .sub {
    margin-top: var(--s1);
    color: var(--ink-3);
    font-size: 13px;
    max-width: 70ch;
  }
  .card-h .field {
    height: 40px;
    border-radius: 10px;
    border-color: transparent;
    background: var(--well);
  }
  .field select {
    min-width: 180px;
  }
  .rcols {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 24px;
  }
  .tsec {
    margin-bottom: var(--s2);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--ink-3);
  }
  .rl {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 7px 0;
    font-size: 13.5px;
    border-bottom: 1px solid var(--rule-soft);
  }
  .rl.muted {
    color: var(--ink-3);
  }
  .rk {
    flex: none;
    display: inline-grid;
    place-items: center;
    width: 20px;
    height: 20px;
    border-radius: 50%;
  }
  .rk.y {
    background: var(--stamp-wash);
    color: var(--stamp);
  }
  .rk.n {
    background: var(--well);
    color: var(--ink-3);
  }
  .dim {
    color: var(--ink-3);
  }
  .tw {
    overflow-x: auto;
    border-top: 1px solid var(--rule);
  }
  .card-b .tw {
    border-top: 0;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th {
    text-align: left;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--ink-3);
    padding: 10px 16px;
    border-bottom: 1px solid var(--rule-soft);
  }
  td {
    padding: 14px 16px;
    vertical-align: middle;
    border-bottom: 1px solid var(--rule-soft);
  }
  tbody tr:last-child td {
    border-bottom: 0;
  }
  th:first-child,
  td:first-child {
    padding-left: 24px;
  }
  .matrix th:not(:first-child),
  .matrix td.mk {
    text-align: center;
  }
  .card-b .matrix th:first-child,
  .card-b .matrix td:first-child {
    padding-left: 0;
  }
  td b {
    font-weight: 600;
  }
  .cfg {
    margin-left: var(--s2);
    padding: 1px 6px;
    border-radius: 4px;
    background: var(--well);
    color: var(--ink-3);
    font-size: 11px;
    font-weight: 500;
    vertical-align: 1px;
  }
  td small {
    display: block;
    color: var(--ink-3);
    font-size: 12px;
    overflow-wrap: anywhere;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .role,
  .zchip {
    font-size: 12px;
    padding: 3px 10px;
    border-radius: 999px;
    white-space: nowrap;
  }
  .role {
    font-weight: 600;
    background: var(--pencil-wash);
    color: var(--ink-2);
  }
  .role.admin {
    background: #ece8fb;
    color: #5b3cc4;
  }
  :global([data-theme='dark']) .role.admin {
    background: #2a2350;
    color: #b7a6ff;
  }
  .zchip {
    background: var(--seal-ink-wash);
    color: var(--accent, var(--seal-ink));
  }
  .act {
    width: 56px;
    text-align: right;
    padding-right: var(--s4);
  }
  tr.on td {
    background: var(--well);
  }
  tr.confirm > td {
    background: var(--well);
    padding: var(--s3) var(--s6);
  }
  tr.confirm.warn > td {
    background: var(--wax-wash);
  }
  .cbox {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--s3);
  }
  .cbox p {
    max-width: 70ch;
    color: var(--ink-2);
  }
  .cact {
    display: flex;
    gap: var(--s2);
  }
  .cact a {
    text-decoration: none;
  }
  .btn.go {
    background: var(--accent, var(--seal-ink));
    border-color: transparent;
    color: #fff;
  }
  .btn.danger {
    background: var(--wax);
    border-color: var(--wax);
    color: #fff;
  }
  .loaderr {
    margin-bottom: var(--s4);
    padding: var(--s3) var(--s4);
    border-radius: var(--r-md);
    background: var(--wax-wash);
    color: var(--wax);
  }
  .bar {
    height: 120px;
  }
  @media (max-width: 1000px) {
    .rcols {
      grid-template-columns: 1fr;
    }
  }
  .linkish {
    all: unset;
    cursor: pointer;
    margin-top: var(--s2);
    color: var(--accent, var(--seal-ink));
    font-size: 12px;
  }
</style>
