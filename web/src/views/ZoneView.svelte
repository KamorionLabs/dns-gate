<script lang="ts">
  import { look, rememberZone } from '../lib/look.svelte';
  import KebabMenu, { type MenuItem } from '../components/KebabMenu.svelte';
  import InfoTip from '../components/kzone/InfoTip.svelte';
  import { untrack } from 'svelte';
  import { api, onBeforeReauth } from '../lib/api';
  import type { AdoptResult, HTTPSRedirect, Me, RRset, RRsetRef, Status, Tombstone, Transfer, ZoneInventory } from '../lib/types';
  import { takeAdopt, type StoredAdopt } from '../lib/adoptDraft';
  import AdoptPanel from '../components/AdoptPanel.svelte';
  import TerraformPanel from '../components/TerraformPanel.svelte';
  import { router, href, journalHref, teamHref, transferHref, transfersHref } from '../lib/router.svelte';
  import { ownership, pickable, reservation, selectionTeam, transferAllowed } from '../lib/teams';
  import { inbox } from '../lib/inbox.svelte';
  import TransferPanel from '../components/teams/TransferPanel.svelte';
  import { needsAttention, statusHelp, statusLabel } from '../lib/labels';
  import { shortHashes, ttl as fmtTTL } from '../lib/format';
  import { identityLabel } from '../lib/identity';
  import { managedSplit } from '../lib/zones';
  import { ruleCovers } from '../lib/folders';
  import { whoCanDoWhat } from '../lib/access';
  import { forbidden, policyState } from '../lib/policy.svelte';
  import Seal from '../components/Seal.svelte';
  import Host from '../components/Host.svelte';
  import ActorChip from '../components/ActorChip.svelte';
  import RelTime from '../components/RelTime.svelte';
  import RRsetDrawer from '../components/RRsetDrawer.svelte';
  import { canCheckPropagation } from '../lib/propagation';
  import Icon from '../components/Icon.svelte';
  import ManageZone from '../components/ManageZone.svelte';
  import ZoneAccessView from '../components/policy/ZoneAccess.svelte';
  import RecordForm from '../components/RecordForm.svelte';
  import KRecordEdit from '../components/kzone/KRecordEdit.svelte';
  import ReviewPanel from '../components/ReviewPanel.svelte';
  import ProviderBadge from '../components/ProviderBadge.svelte';
  import ForwardsSection from '../components/ForwardsSection.svelte';
  import ForwardForm from '../components/ForwardForm.svelte';
  import { canChange, canWriteForwards, canWriteZone, readOnlyLabel } from '../lib/rights';
  import { URLFWD, filterForwards, forwardsVisible, isForward, splitForwards, typeLabel } from '../lib/forwards';
  import { keysAfter, rebase, stage, stagedFor, stagedKey, unstage, valuesOf, type StagedChange } from '../lib/staging';
  import { saveStaged, takeStaged } from '../lib/stagedDraft';
  import { providerLabel } from '../lib/labels';
  import { t, num } from '../lib/i18n';

  let { zone }: { zone: string } = $props();
  $effect(() => rememberZone(zone));

  let inv = $state<ZoneInventory | null>(null);
  let error = $state<string | null>(null);

  let me = $state<Me | null>(null);
  let selecting = $state(false);
  let picked = $state<string[]>([]);
  let adoptOpen = $state(false);
  let tfOpen = $state(false);
  let adoptForbidden = $state(false);
  let restored = $state<StoredAdopt | null>(null);

  // Record sets of one team selected for a transfer to another team.
  let transferring = $state(false);
  let tpicked = $state<string[]>([]);
  let transferOpen = $state(false);
  let sentTransfer = $state<Transfer | null>(null);

  // DNS changes staged in this zone, reviewed and applied together.
  let staged = $state<StagedChange[]>([]);
  let formFor = $state<{ rr?: RRset; staged?: StagedChange } | null>(null);
  let fwdFormFor = $state<{ rr?: RRset; staged?: StagedChange } | null>(null);
  let reviewOpen = $state(false);
  let provider = $state<string | undefined>(undefined);
  // Whether the URL forwards of the zone answer HTTPS (GET /forwards), when known.
  let https = $state<HTTPSRedirect | undefined>(undefined);

  const loadHTTPS = () =>
    api
      .forwards(zone)
      .then((l) => (https = l.https))
      .catch(() => (https = undefined));

  const load = () =>
    api
      .inventory(zone)
      .then((z) => {
        inv = z;
        // a zone that is not managed has nothing to adopt, export or change
        if (z.unmanaged) tfOpen = adoptOpen = selecting = false;
        if (z.unmanaged) staged = [];
        if (!z.unmanaged && z.provider?.toLowerCase() !== 'route53') void loadHTTPS();
        if (z.provider) provider = z.provider;
        else if (!provider)
          api
            .zones()
            .then((zs) => (provider = zs.find((x) => x.zone === zone)?.provider))
            .catch(() => {});
      })
      .catch((e: Error) => (error = e.message));

  const unmanaged = $derived(!!inv?.unmanaged);

  // Once per zone (the view is keyed by zone): reading the zone prop would
  // otherwise run this again on every change of the URL parameters.
  $effect(() =>
    untrack(() => {
      load();
      api.me().then((m) => (me = m)).catch(() => (me = null));
      // #/zones/<zone>?export=terraform opens the export (link from the zones page).
      if (router.params.get('export') === 'terraform') tfOpen = true;
      staged = takeStaged(zone);
      const r = takeAdopt(zone);
      if (r) {
        restored = r;
        picked = (r.selection.rrsets ?? []).map((x) => `${x.host}/${x.type}`);
        adoptOpen = true;
      }
    }),
  );

  // Adoption needs dns.record.adopt on this zone. Without the effective
  // permissions in /me, the button stays and the gate answers.
  const adoptAllowed = $derived(
    !adoptForbidden &&
      (!me?.permissions || me.permissions.some((p) => p.actions.includes('dns.record.adopt') && ruleCovers(p, zone))),
  );
  const adoptWhyNot = t('Adopting needs the dns.record.adopt permission on this zone. Ask a policy administrator.');

  // A plan or apply may ask for a fresh sign-in: the staged changes come back after it.
  $effect(() => onBeforeReauth(() => saveStaged(zone, staged)));

  const canAdd = $derived(!!inv && !unmanaged && canWriteZone(me, zone));
  const canAddForward = $derived(!!inv && !unmanaged && https?.status !== 'unsupported' && canWriteForwards(me, zone));
  const verdict = (r: RRset) => canChange(me, zone, r, unmanaged);
  const tombstones = $derived<Tombstone[]>(inv?.tombstones ?? []);
  const reservedFor = (r: RRset) => (r.status === 'foreign' ? reservation(tombstones, r.host, r.type) : undefined);
  const owns = (r: RRset) => ownership(me, zone, r, unmanaged, reservedFor(r));
  const split = $derived(splitForwards(inv?.rrsets ?? []));
  const existingAfter = $derived(keysAfter(split.records, staged.filter((c) => !isForward(c))));
  const forwardsAfter = $derived(keysAfter(split.forwards, staged.filter(isForward)));

  // Kamorion layout: the record set edited in its own table row (key host/type).
  let inlineKey = $state<string | null>(null);
  function onstage(c: StagedChange) {
    staged = stage(staged, c);
    formFor = fwdFormFor = null;
    inlineKey = null;
  }
  function edit(r: RRset) {
    router.setParams({ rr: undefined });
    if (kam && !isForward(r)) {
      inlineKey = keyOf(r);
      return;
    }
    const f = { rr: r, staged: stagedFor(staged, r.host, r.type) };
    if (isForward(r)) fwdFormFor = f;
    else formFor = f;
  }
  function remove(r: RRset) {
    staged = stage(staged, { kind: 'delete', host: r.host, type: r.type, before: r });
  }
  const undo = (k: string) => (staged = unstage(staged, k));
  function openForm() {
    router.setParams({ rr: undefined });
    formFor = {};
  }
  function openForwardForm() {
    router.setParams({ rr: undefined });
    fwdFormFor = {};
  }
  function editStaged(c: StagedChange) {
    const rr = c.kind === 'create' ? undefined : inv?.rrsets.find((r) => r.host === c.host && r.type === c.type);
    if (isForward(c)) fwdFormFor = { rr, staged: c };
    else formFor = { rr, staged: c };
  }
  async function reloadForReview(): Promise<StagedChange[]> {
    const z = await api.inventory(zone);
    inv = z;
    const { kept, dropped } = rebase(staged, z.rrsets);
    staged = kept;
    return dropped;
  }
  const stageSign = { create: '+', update: '~', delete: '−' } as const;

  const keyOf = (r: { host: string; type: string }) => `${r.host}/${r.type}`;
  const pickedRefs = $derived(
    picked.map((k): RRsetRef => {
      const i = k.lastIndexOf('/');
      return { host: k.slice(0, i), type: k.slice(i + 1) };
    }),
  );
  const togglePick = (r: RRset) =>
    (picked = picked.includes(keyOf(r)) ? picked.filter((k) => k !== keyOf(r)) : [...picked, keyOf(r)]);

  const transferRefs = $derived(
    tpicked.map((k): RRsetRef => {
      const i = k.lastIndexOf('/');
      return { host: k.slice(0, i), type: k.slice(i + 1) };
    }),
  );
  const transferSel = $derived(selectionTeam(transferRefs, inv?.rrsets ?? [], tombstones));
  const transferFrom = $derived(transferSel.from);
  const transferGate = $derived(transferAllowed(me, zone));
  const toggleTransfer = (k: string) => (tpicked = tpicked.includes(k) ? tpicked.filter((x) => x !== k) : [...tpicked, k]);
  const tombPickable = (t: Tombstone) => !transferFrom || t.team === transferFrom;
  function stopTransfer() {
    transferring = false;
    tpicked = [];
  }
  /** Opens the transfer selection with one record set selected. */
  function transferOne(r: RRset) {
    router.setParams({ rr: undefined });
    selecting = false;
    picked = [];
    transferring = true;
    tpicked = [keyOf(r)];
    transferOpen = true;
  }
  function onTransferSent(t: Transfer) {
    sentTransfer = t;
    void inbox.load(true);
    if (t.status === 'applied') load();
  }
  function closeTransfer() {
    transferOpen = false;
    if (sentTransfer) stopTransfer();
  }

  function onAdopted(_r: AdoptResult) {
    picked = [];
    selecting = false;
    load();
  }

  /** Opens the adoption flow with one record set selected. */
  function adoptOne(r: RRset) {
    if (!adoptAllowed || r.protected || r.type === 'SOA' || r.read_only) return;
    router.setParams({ rr: undefined });
    picked = [keyOf(r)];
    adoptOpen = true;
  }

  const q = $derived(router.params.get('q') ?? '');
  const typeF = $derived(router.params.get('type') ?? '');
  const ownerF = $derived(router.params.get('owner') ?? '');
  const selectedKey = $derived(router.params.get('rr') ?? '');

  // Zone-file order: sort by reversed labels so children sit under their parents.
  const sortKey = (r: RRset) => (r.host === '@' ? '' : r.host.split('.').reverse().join('.')) + ' ' + r.type;
  const sorted = (l: RRset[]) => [...l].sort((a, b) => sortKey(a).localeCompare(sortKey(b)));
  // The record table holds the record sets; the URL forwards have their own section.
  const rrsets = $derived(sorted(split.records));
  const forwardSets = $derived(sorted(split.forwards));

  const bucket = (s: Status) => (s === 'missing' ? 'tainted' : s);
  const counts = $derived(
    rrsets.reduce<Record<string, number>>((c, r) => ((c[bucket(r.status)] = (c[bucket(r.status)] ?? 0) + 1), c), {}),
  );
  const attentionCount = $derived((counts.tainted ?? 0) + (counts.pending ?? 0));
  const types = $derived([...new Set(rrsets.map((r) => r.type))].sort());
  const owners = $derived([...new Set((inv?.rrsets ?? []).map((r) => r.owner).filter((o): o is string => !!o))].sort());
  const foreignAll = $derived((inv?.rrsets ?? []).filter((r) => r.status === 'foreign').length);
  const managedAll = $derived((inv?.rrsets ?? []).filter((r) => r.status === 'managed').length);
  const adoptTypes = $derived(forwardSets.length ? [...types, URLFWD] : types);

  // Status filter, always visible in the URL: when absent, the zone's needs
  // decide (attention, then managed, then all) and the URL is updated.
  const statusKeys = ['all', 'attention', 'managed', 'tainted', 'pending', 'foreign'] as const;
  type StatusKey = (typeof statusKeys)[number];
  // Kamorion: a zone opens on all its records; the drift stays one tab away.
  const defaultStatus = $derived<StatusKey>(look.brand === 'kamorion' ? 'all' : attentionCount > 0 ? 'attention' : (counts.managed ?? 0) > 0 ? 'managed' : 'all');
  const rawStatus = $derived(router.params.get('status') ?? '');
  const statusF = $derived<StatusKey>((statusKeys as readonly string[]).includes(rawStatus) ? (rawStatus as StatusKey) : defaultStatus);
  $effect(() => {
    // Waits for the look on a first visit: the default filter depends on it.
    if (inv && look.known && !(statusKeys as readonly string[]).includes(rawStatus)) untrack(() => router.setParams({ status: defaultStatus }));
  });

  const inStatus = (r: RRset, s: StatusKey) =>
    s === 'all' || (s === 'attention' ? needsAttention(r.status) : bucket(r.status) === s);

  const shown = $derived(
    rrsets.filter((r) => {
      if (!inStatus(r, statusF)) return false;
      if (typeF && r.type !== typeF) return false;
      if (ownerF && r.owner !== ownerF) return false;
      if (kam && !techF && !q && isTech(r)) return false;
      if (q) {
        const n = q.toLowerCase();
        const who = [r.created_by, r.updated_by].flatMap((a) => (a ? [a.name, identityLabel(a).label] : []));
        const hay = [r.host, r.type, r.owner ?? '', ...who, ...valuesOf(r)].join(' ').toLowerCase();
        if (!hay.includes(n)) return false;
      }
      return true;
    }),
  );

  // Thousands of record sets: one page at a time, page number in the URL.
  const PAGE = 100;
  const pages = $derived(Math.max(1, Math.ceil(shown.length / PAGE)));
  const page = $derived(Math.min(pages, Math.max(1, Number(router.params.get('page')) || 1)));
  const pageRows = $derived(shown.slice((page - 1) * PAGE, page * PAGE));
  const setFilter = (u: Record<string, string | undefined>) => router.setParams({ ...u, page: undefined });
  const goPage = (n: number) => router.setParams({ page: n > 1 ? String(n) : undefined });

  const selected = $derived((inv?.rrsets ?? []).find((r) => `${r.host}/${r.type}` === selectedKey) ?? null);
  const selectedVerdict = $derived(selected ? verdict(selected) : null);

  const tabs = $derived(
    [
      { key: 'all' as const, label: t('All'), n: rrsets.length, always: true },
      { key: 'attention' as const, label: t('Needs attention'), n: attentionCount, always: false },
      { key: 'managed' as const, label: statusLabel.managed, n: counts.managed ?? 0, always: true },
      { key: 'tainted' as const, label: statusLabel.tainted, n: counts.tainted ?? 0, always: false },
      { key: 'pending' as const, label: statusLabel.pending, n: counts.pending ?? 0, always: false },
      { key: 'foreign' as const, label: statusLabel.foreign, n: counts.foreign ?? 0, always: true },
    ].filter((tab) => tab.always || tab.n > 0 || statusF === tab.key),
  );
  const tabHelp: Partial<Record<StatusKey, string>> = {
    attention: t('Drifted, missing or pending record sets'),
    managed: statusHelp.managed,
    tainted: statusHelp.tainted,
    pending: statusHelp.pending,
    foreign: statusHelp.foreign,
  };

  const open = (r: RRset) => {
    if (selecting) {
      if (r.status === 'foreign') togglePick(r);
      return;
    }
    if (transferring) {
      if (pickable(r, transferFrom) || tpicked.includes(keyOf(r))) toggleTransfer(keyOf(r));
      return;
    }
    router.setParams({ rr: `${r.host}/${r.type}` }, true);
  };
  const shownForeign = $derived(shown.filter((r) => r.status === 'foreign' && !r.protected));

  const showForwards = $derived(!!inv && forwardsVisible({ count: forwardSets.length, provider, https, unmanaged }));
  const shownForwards = $derived(filterForwards(forwardSets, q, ownerF));
  // While selecting for an adoption or a transfer, forwards are picked like record sets.
  const forwardPick = $derived.by(() => {
    if (selecting)
      return (r: RRset) => ({ show: r.status === 'foreign' && !r.protected, checked: picked.includes(keyOf(r)), inert: r.status !== 'foreign' || r.protected });
    if (transferring)
      return (r: RRset) => {
        const on = tpicked.includes(keyOf(r));
        const ok = pickable(r, transferFrom);
        return { show: ok || on, checked: on, inert: !ok && !on };
      };
    return undefined;
  });
  const shownTransferable = $derived(shown.filter((r) => pickable(r, transferFrom ?? (ownerF || undefined))));
  const close = () => router.setParams({ rr: undefined });
  const rowKey = (e: KeyboardEvent, r: RRset) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (kam && inlineEditable(r)) inlineKey = inlineKey === keyOf(r) ? null : keyOf(r);
      else open(r);
    }
  };
  const lastActor = (r: RRset) => r.updated_by ?? r.created_by;
  const lastAt = (r: RRset) => r.updated_at ?? r.created_at;
  const owned = (r: RRset) => r.status !== 'foreign';
  const fullName = (r: RRset) => (r.host === '@' ? zone : `${r.host}.${zone}`);

  // Long values stay on one line; "+N more" unfolds the rest in place.
  let expanded = $state<string[]>([]);
  const toggleValues = (r: RRset) =>
    (expanded = expanded.includes(keyOf(r)) ? expanded.filter((k) => k !== keyOf(r)) : [...expanded, keyOf(r)]);

  let copiedKey = $state<string | null>(null);
  async function copyName(r: RRset) {
    try {
      await navigator.clipboard.writeText(fullName(r));
      copiedKey = keyOf(r);
      setTimeout(() => (copiedKey = null), 1400);
    } catch {
      copiedKey = null;
    }
  }

  // Who can do what here, from the policy (hidden without policy.read).
  let accessOpen = $state(false);
  $effect(() => {
    if (accessOpen) void policyState.load();
  });
  const access = $derived(policyState.data ? whoCanDoWhat(policyState.data, [zone])[0] : undefined);
  const stop = (e: Event) => e.stopPropagation();

  // Kamorion look: header, card and a ⋯ menu per row; the ledger look is unchanged.
  const kam = $derived(look.brand === 'kamorion');
  // A click in a row's menu or info tip stays there instead of opening the row.
  const rowClick = (e: MouseEvent, r: RRset) => {
    if (e.target instanceof Element && e.target.closest('.kebab, .infotip')) return;
    if (inlineEditable(r)) inlineKey = inlineKey === keyOf(r) ? null : keyOf(r);
    else open(r);
  };
  // A record set the viewer may change opens its editor in place; any other its details.
  const inlineEditable = (r: RRset) =>
    !selecting && !transferring && owned(r) && !isForward(r) && verdict(r).ok && stagedFor(staged, r.host, r.type)?.kind !== 'delete';
  /** Actions of one row that the console already runs; one the user may not run stays, disabled, with why. */
  function rowMenu(r: RRset): MenuItem[] {
    const st = stagedFor(staged, r.host, r.type);
    const v = verdict(r);
    const no = (ok: boolean, why: string) => (ok ? {} : { disabled: true, hint: why });
    const items: MenuItem[] = [{ label: t('Details'), onclick: () => router.setParams({ rr: keyOf(r) }, true) }];
    if (owned(r)) items.push({ label: t('Edit'), onclick: () => edit(r), ...no(v.ok && st?.kind !== 'delete', v.ok ? t('Will be deleted') : v.text) });
    if (st) items.push({ label: t('Undo'), onclick: () => undo(keyOf(r)) });
    if (r.status === 'foreign') {
      const why = !adoptAllowed
        ? adoptWhyNot
        : r.protected
          ? t('Protected by the base policy: it cannot be adopted.')
          : r.type === 'SOA' || r.read_only
            ? t('Managed by the DNS provider: it cannot be adopted.')
            : '';
      items.push({ label: t('Adopt'), onclick: () => adoptOne(r), ...no(!why, why) });
    }
    if (pickable(r)) items.push({ label: t('Transfer…'), onclick: () => transferOne(r), ...no(transferGate.ok, transferGate.text) });
    items.push({ label: t('Copy the name'), onclick: () => void copyName(r) }, { label: t('Zone journal'), href: journalHref({ zone }) });
    if (owned(r) && !st) items.push({ label: t('Delete'), danger: true, onclick: () => remove(r), ...no(v.ok, v.ok ? '' : v.text) });
    return items;
  }

  function toggleAdopting() {
    if (!adoptAllowed) return;
    stopTransfer();
    selecting = !selecting;
    if (!selecting) picked = [];
  }
  function toggleTransferring() {
    if (transferring) stopTransfer();
    else {
      selecting = false;
      picked = [];
      transferring = true;
    }
  }
  /** Kamorion: the bulk actions of the zone, in one menu at the end of the toolbar. */
  const bulkMenu = $derived.by((): MenuItem[] => {
    if (!inv || unmanaged) return [];
    const items: MenuItem[] = [];
    if (foreignAll > 0)
      items.push({ label: selecting ? t('Selecting…') : t('Adopt…'), onclick: toggleAdopting, ...(adoptAllowed ? {} : { disabled: true, hint: adoptWhyNot }) });
    if (managedAll + tombstones.length > 0 && transferGate.ok) items.push({ label: transferring ? t('Selecting…') : t('Transfer…'), onclick: toggleTransferring });
    items.push({ label: t('Export Terraform'), onclick: () => (tfOpen = true) });
    return items;
  });

  // Kamorion: certificate validation names (_<32 hex>) stay hidden unless asked for or searched.
  const isTech = (r: RRset) => /^_[0-9a-f]{32}(\.|$)/.test(r.host);
  let techF = $state(false);
  const techCount = $derived(rrsets.filter(isTech).length);

  // Kamorion: no status tabs; the status filters sit in the team select, after the teams.
  const teamSel = $derived(statusF !== 'all' ? `status:${statusF}` : ownerF ? `owner:${ownerF}` : '');
  function pickTeam(v: string) {
    const i = v.indexOf(':');
    const [k, x] = [v.slice(0, Math.max(0, i)), v.slice(i + 1)];
    setFilter({ status: k === 'status' ? x : 'all', owner: k === 'owner' ? x : undefined });
  }
  // managed and attention only come from older links: listed while selected.
  const statusOpts = $derived(
    (['foreign', 'tainted', 'pending', 'managed', 'attention'] as const).filter(
      (s) => s === statusF || s === 'foreign' || s === 'tainted' || (s === 'pending' && (counts.pending ?? 0) > 0),
    ),
  );
  const statusOptLabel = (s: (typeof statusOpts)[number]) =>
    s === 'tainted' ? t('Drifted records') : s === 'attention' ? t('Needs attention') : statusLabel[s];

  // Copied from the mockup: named steps, whole hours, else seconds (600 shows as "600 s").
  const TTLS: [number, string][] = [[60, '1 min'], [300, '5 min'], [1800, '30 min'], [3600, '1 h'], [43200, '12 h'], [86400, '1 day']];
  const ttlLabel = (s: number) => {
    const n = TTLS.find((x) => x[0] === s);
    return n ? t(n[1]) : s >= 3600 && s % 3600 === 0 ? `${s / 3600} h` : `${s} s`;
  };

  /** Kamorion: the chips under a record name, each with its (i) help. */
  function kchips(r: RRset): { cls: string; label: string; tip?: string }[] {
    const c: { cls: string; label: string; tip?: string }[] = [];
    if (r.alias) c.push({ cls: 'alias', label: t('AWS alias'), tip: t('Route 53 alias: points to an AWS resource (CloudFront, ALB) instead of a value.') });
    if (r.status === 'foreign')
      c.push({ cls: 'foreign', label: t('outside the gate'), tip: t('Exists at {provider} but was never created or adopted through DNS Gate. Nobody can change it here until an administrator adopts it.', { provider: provider ? providerLabel(provider) : t('the DNS provider') }) });
    if (r.status === 'tainted') c.push({ cls: 'tainted', label: t('changed outside the gate'), tip: statusHelp.tainted });
    if (r.status === 'missing') c.push({ cls: 'missing', label: t('deleted outside the gate'), tip: statusHelp.missing });
    if (r.protected) c.push({ cls: 'prot', label: t('protected'), tip: t('Protected by the base policy: no role can change it through the gate, even after adoption.') });
    else {
      const ro = readOnlyLabel(r);
      const v = verdict(r);
      if (ro) c.push({ cls: 'prot', label: ro, tip: v.ok ? undefined : v.text });
    }
    if (r.status === 'pending') c.push({ cls: 'pending', label: t('pending'), tip: statusHelp.pending });
    return c;
  }
</script>

{#if kam}
<header class="khead">
  <div class="title">
    <p class="eyebrow">{t('DNS zone')}</p>
    <h1>{zone}</h1>
    <p class="lead">
      {#if inv}
        {#if unmanaged}<span class="num">{num(rrsets.length)}</span> {t('record sets')}{:else}{t('{n} record sets · {m} managed by the gate', { n: num(rrsets.length), m: num(counts.managed ?? 0) })}{/if}
      {:else if !error}{t('loading…')}{/if}
    </p>
  </div>
  {#if canAdd}
    <button class="btn primary" type="button" onclick={openForm}><Icon name="plus" size={14} />{t('Add a record')}</button>
  {/if}
</header>
{:else}
<nav class="crumbs" aria-label={t('Breadcrumb')}><a href={href('/')}>{t('Zones')}</a><span aria-hidden="true">/</span></nav>

<header class="head">
  <div class="title">
    <h1 class="mono">{zone}</h1>
    <p class="meta">
      {#if provider}<ProviderBadge {provider} />{/if}
      {#if inv}
        <span class="num">{num(rrsets.length)}</span> {t('record sets')}{#if forwardSets.length}{' '}· <span class="num">{num(forwardSets.length)}</span> {t(forwardSets.length === 1 ? 'URL forward' : 'URL forwards')}{/if} · {t('synced')} <RelTime iso={inv.last_synced_at} /> ·
        <a href={journalHref({ zone })}>{t('journal')}</a>
      {:else if !error}{t('loading…')}{/if}
    </p>
  </div>
  {#if inv && !unmanaged}
    <div class="summary">
      <span class="split">{managedSplit({ managed: counts.managed ?? 0, foreign: counts.foreign ?? 0 })}</span>
      {#if counts.tainted}<button class="chip wax" type="button" title={statusHelp.tainted} onclick={() => setFilter({ status: 'tainted' })}><Seal status="tainted" size={12} />{(counts.tainted === 1 ? t('1 drifted') : t('{n} drifted', { n: counts.tainted }))}</button>{/if}
      {#if counts.pending}<button class="chip brass" type="button" title={statusHelp.pending} onclick={() => setFilter({ status: 'pending' })}><Seal status="pending" size={12} />{t('{n} pending', { n: counts.pending })}</button>{/if}
    </div>
  {/if}
</header>
{/if}

{#if unmanaged}
  <aside class="unmanaged" aria-label={t('Zone not managed')}>
    <div class="utext">
      <h2><Icon name="lock" size={14} /> {t('Not managed by the gate')}</h2>
      <p>{t('This zone was found at {provider} and is shown read-only: the gate writes nothing here, and changes, adoption and Terraform export are unavailable until the zone is managed.', { provider: provider ? providerLabel(provider) : t('the DNS provider') })}</p>
    </div>
    <ManageZone {zone} {me} />
  </aside>
{:else if inv && !kam && !forbidden(policyState.error)}
  <details class="access" bind:open={accessOpen}>
    <summary>{t('Who can do what in this zone')}</summary>
    {#if policyState.error}
      <p class="dim">{policyState.error.message}</p>
    {:else if access}
      <ZoneAccessView {access} showZone={false} />
    {:else}
      <div class="skeleton bar"></div>
    {/if}
  </details>
{/if}

{#if error}
  <div class="empty"><strong>{t('This zone could not be loaded')}</strong>{error}</div>
{:else}
  <div class:kcard={kam}>
  {#if kam}
    <div class="ktools">
      <label class="field search">
        <Icon name="search" size={14} />
        <span class="sr-only">{t('Search records')}</span>
        <input type="search" placeholder={t('Search a name or a value')} value={q} oninput={(e) => setFilter({ q: e.currentTarget.value || undefined })} />
      </label>
      <label class="field">
        <span class="sr-only">{t('Type')}</span>
        <select value={typeF} onchange={(e) => setFilter({ type: e.currentTarget.value || undefined })}>
          <option value="">{t('All types')}</option>
          {#each types as ty (ty)}<option value={ty}>{ty}</option>{/each}
        </select>
        <span class="chev"><Icon name="chevron" size={12} /></span>
      </label>
      <label class="field">
        <span class="sr-only">{t('Owner team')}</span>
        <select value={teamSel} onchange={(e) => pickTeam(e.currentTarget.value)}>
          <option value="">{t('All teams')}</option>
          {#each owners as o (o)}<option value="owner:{o}">{o}</option>{/each}
          {#each statusOpts as s (s)}<option value="status:{s}">{statusOptLabel(s)}</option>{/each}
        </select>
        <span class="chev"><Icon name="chevron" size={12} /></span>
      </label>
      <label class="kcheck" title={t('Technical names starting with _ followed by 32 characters, created to validate certificates. Hidden to lighten the list.')}>
        <input type="checkbox" bind:checked={techF} />
        {t('Certificate validations ({n})', { n: num(techCount) })}
      </label>
      {#if bulkMenu.length}<span class="kmore"><KebabMenu items={bulkMenu} label={t('More actions')} /></span>{/if}
    </div>
  {:else}
  <div class="filters">
    <div class="tabs" role="radiogroup" aria-label={t('Filter by status')}>
      {#each tabs as tab (tab.key)}
        <button
          role="radio"
          type="button"
          aria-checked={statusF === tab.key}
          title={tabHelp[tab.key]}
          class="tab {tab.key}"
          onclick={() => setFilter({ status: tab.key })}
        >
          {#if tab.key !== 'all' && tab.key !== 'attention'}<Seal status={tab.key} size={12} />{/if}
          {tab.label}
          <span class="count num">{inv ? num(tab.n) : '…'}</span>
        </button>
      {/each}
    </div>
    <div class="right">
      {#if canAdd && !kam}
        <button class="btn primary" type="button" onclick={openForm}><Icon name="plus" size={14} />{t('Add record')}</button>
      {/if}
      <label class="field search">
        <Icon name="search" size={14} />
        <span class="sr-only">{t('Search records')}</span>
        <input
          type="search"
          placeholder={t('Host, value, owner, actor…')}
          value={q}
          oninput={(e) => setFilter({ q: e.currentTarget.value || undefined })}
        />
      </label>
      <label class="field">
        <span class="sr-only">{t('Type')}</span>
        <select value={typeF} onchange={(e) => setFilter({ type: e.currentTarget.value || undefined })}>
          <option value="">{t('All types')}</option>
          {#each types as ty (ty)}<option value={ty}>{ty}</option>{/each}
        </select>
        <span class="chev"><Icon name="chevron" size={12} /></span>
      </label>
      {#if owners.length}
        <label class="field">
          <span class="sr-only">{t('Owner team')}</span>
          <select value={ownerF} onchange={(e) => setFilter({ owner: e.currentTarget.value || undefined })}>
            <option value="">{t('All owners')}</option>
            {#each owners as o (o)}<option value={o}>{o}</option>{/each}
          </select>
          <span class="chev"><Icon name="chevron" size={12} /></span>
        </label>
      {/if}
      {#if inv && !unmanaged && foreignAll > 0}
        <button
          class="btn"
          class:on={selecting}
          type="button"
          aria-pressed={selecting}
          aria-disabled={!adoptAllowed}
          title={adoptAllowed ? t('Select record sets that are not managed and adopt them') : adoptWhyNot}
          onclick={toggleAdopting}
        >
          <Seal status="managed" size={13} />{selecting ? t('Selecting…') : t('Adopt…')}
        </button>
      {/if}
      {#if inv && !unmanaged && managedAll + tombstones.length > 0 && transferGate.ok}
        <button
          class="btn"
          class:on={transferring}
          type="button"
          aria-pressed={transferring}
          title={t('Select record sets of one team and ask for their transfer to another team')}
          onclick={toggleTransferring}
        >
          <Icon name="transfer" size={14} />{transferring ? t('Selecting…') : t('Transfer…')}
        </button>
      {/if}
      {#if inv && !unmanaged}<button class="btn" type="button" onclick={() => (tfOpen = true)}><Icon name="download" size={14} />{t('Export Terraform')}</button>{/if}
    </div>
  </div>
  {/if}

  {#if inv && !unmanaged && !adoptAllowed && foreignAll > 0 && (statusF === 'foreign' || statusF === 'all')}
    <p class="note"><Icon name="lock" size={12} /> {adoptWhyNot}</p>
  {/if}
  {#if sentTransfer}
    <p class="note sent" role="status">
      <Icon name="transfer" size={12} />
      {#if sentTransfer.status === 'applied'}
        {@const moved = sentTransfer.moved ?? sentTransfer.rrsets.length}
        {t(moved === 1 ? '{n} record set transferred from team {from} to {to}{self}.' : '{n} record sets transferred from team {from} to {to}{self}.', { n: moved, from: sentTransfer.from_team, to: sentTransfer.to_team, self: sentTransfer.self_approved ? ' ' + t('(self-approved)') : '' })}
      {:else if sentTransfer.status === 'applying'}
        {t('Transfer from team {from} to {to} approved: the gate applies it as soon as the zone is free.', { from: sentTransfer.from_team, to: sentTransfer.to_team })}
      {:else}
        {t(sentTransfer.rrsets.length === 1 ? 'Transfer of {n} record set from team {from} to {to} requested: nothing moves until it is approved.' : 'Transfer of {n} record sets from team {from} to {to} requested: nothing moves until it is approved.', { n: sentTransfer.rrsets.length, from: sentTransfer.from_team, to: sentTransfer.to_team })}
      {/if}
      <a href={transferHref(sentTransfer.id)}>{t('Open the request')}</a>
      <button class="btn quiet small" type="button" aria-label={t('Dismiss')} onclick={() => (sentTransfer = null)}><Icon name="x" size={12} /></button>
    </p>
  {/if}

  {#if kam}
  <div class="sheet">
    <table class="ktable" class:ro={unmanaged}>
      <colgroup>
        <col class="w-ktype" />
        <col class="w-name" />
        <col />
        <col class="w-kttl" />
        {#if !unmanaged}<col class="w-kact" />{/if}
      </colgroup>
      <thead>
        <tr>
          <th>{t('Type')}</th>
          <th>{t('Name')}</th>
          <th>{t('Content')}</th>
          <th>TTL</th>
          {#if !unmanaged}<th><span class="sr-only">{t('Actions')}</span></th>{/if}
        </tr>
      </thead>
      <tbody>
        {#if !inv}
          {#each [0, 1, 2, 3, 4] as i (i)}
            <tr class="loading"><td colspan="5"><div class="skeleton bar"></div></td></tr>
          {/each}
        {:else}
          {#each pageRows as r (r.host + '/' + r.type)}
            {@const k = keyOf(r)}
            {@const isOpen = expanded.includes(k)}
            {@const st = stagedFor(staged, r.host, r.type)}
            {@const v = verdict(r)}
            {@const vals = r.alias ? [r.alias.target] : valuesOf(r)}
            {@const chips = kchips(r)}
            <tr
              class="{r.status}{st ? ' staged-' + st.kind : ''}"
              class:owned={owned(r)}
              class:selected={selected === r || inlineKey === k || (selecting && picked.includes(k)) || (transferring && tpicked.includes(k))}
              class:inert={(selecting && (r.status !== 'foreign' || r.protected)) || (transferring && !pickable(r, transferFrom) && !tpicked.includes(k))}
              tabindex="0"
              onclick={(e) => rowClick(e, r)}
              onkeydown={(e) => rowKey(e, r)}
              aria-label="{fullName(r)} {r.type}, {statusLabel[r.status]}{r.owner ? ', ' + t('owned by {team}', { team: r.owner }) : ''}"
            >
              <td><span class="tchip {r.type}">{r.type}</span></td>
              <td class="c-name">
                <div class="rn" title={fullName(r)}>
                  {#if !v.ok}<span class="ico" role="img" aria-label={t('Read-only: {text}', { text: v.text })} title={v.text}><Icon name="lock" size={13} /></span>{/if}
                  {#if r.host === '@'}@<span class="apex">{t('root')}</span>{:else}<span class="nm">{r.host}</span>{/if}
                  {#if r.expires_at}<span class="ephemeral" title={t('Ephemeral record, removed automatically')}><Icon name="clock" size={12} /><RelTime iso={r.expires_at} /></span>{/if}
                </div>
                {#if chips.length}
                  <div class="kchips">
                    {#each chips as c (c.label)}
                      <span class="st {c.cls}">{c.label}{#if c.tip}<InfoTip text={c.tip} label={t('About the status {status}', { status: c.label })} />{/if}</span>
                    {/each}
                  </div>
                {/if}
              </td>
              <td class="c-values">
                <ul class="mono" class:alias={!!r.alias}>
                  {#each isOpen ? vals : vals.slice(0, 2) as val (val)}<li title={r.alias ? t('Alias of {target} (hosted zone {id})', { target: r.alias.target, id: r.alias.hosted_zone_id }) : val}>{shortHashes(val)}</li>{/each}
                </ul>
                {#if vals.length > 2}
                  <button class="more" type="button" aria-expanded={isOpen} onclick={(e) => { stop(e); toggleValues(r); }}>
                    {isOpen ? t('Show less') : t('+ {n} more values', { n: vals.length - 2 })}
                  </button>
                {/if}
                {#if st}
                  <span class="stagedtag {st.kind}">{st.kind === 'delete' ? t('Will be deleted') : t('Will change to {value}', { value: (st.values ?? []).length === 1 ? (st.values?.[0] ?? '') : t('{n} values', { n: (st.values ?? []).length }) }) + (st.ttl !== r.ttl ? ` · TTL ${fmtTTL(st.ttl ?? 0)}` : '')}</span>
                {/if}
              </td>
              <td class="c-ttl">{ttlLabel(r.ttl)}</td>
              {#if !unmanaged}
                <td class="c-act">
                  {#if selecting && r.status === 'foreign' && !r.protected}
                    <input type="checkbox" class="pick" checked={picked.includes(k)} onclick={stop} onchange={() => togglePick(r)} aria-label={t('Select {host} {type}', { host: r.host, type: r.type })} />
                  {:else if transferring && (pickable(r, transferFrom) || tpicked.includes(k))}
                    <input type="checkbox" class="pick" checked={tpicked.includes(k)} onclick={stop} onchange={() => toggleTransfer(k)} aria-label={t('Select {host} {type} for a transfer', { host: r.host, type: r.type })} />
                  {:else if !selecting && !transferring}
                    <KebabMenu items={rowMenu(r)} label={t('Actions of {host} {type}', { host: r.host, type: r.type })} />
                  {/if}
                </td>
              {/if}
            </tr>
            {#if inlineKey === k && !unmanaged}
              <tr class="kedit-row">
                <td colspan="5">
                  <KRecordEdit
                    {zone}
                    rr={r}
                    staged={st}
                    existing={existingAfter}
                    {onstage}
                    ondelete={st ? undefined : () => { remove(r); inlineKey = null; }}
                    ondetails={() => { inlineKey = null; router.setParams({ rr: k }, true); }}
                    onclose={() => (inlineKey = null)}
                  />
                </td>
              </tr>
            {/if}
          {:else}
            <tr class="none">
              <td colspan="5">
                <div class="empty">
                  <strong>{t('No record sets match')}</strong>
                  {#if statusF !== 'all' || q || typeF || ownerF}
                    <button class="btn" type="button" onclick={() => setFilter({ status: 'all', q: undefined, type: undefined, owner: undefined })}>{t('Show the whole zone')}</button>
                  {/if}
                </div>
              </td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
  {:else}
  <div class="sheet">
    <table class:ro={unmanaged}>
      <colgroup>
        <col class="w-seal" />
        <col class="w-name" />
        <col class="w-type" />
        <col />
        <col class="w-ttl" />
        <col class="w-owner" />
        <col class="w-last" />
        {#if !unmanaged}<col class="w-act" />{/if}
      </colgroup>
      <thead>
        <tr>
          <th class="c-seal"><span class="sr-only">{t('Status')}</span></th>
          <th>{t('Name')}</th>
          <th class="c-type">{t('Type')}</th>
          <th>{t('Values')}</th>
          <th class="c-ttl">TTL</th>
          <th class="c-owner">{t('Owner')}</th>
          <th class="c-custody">{t('Last change')}</th>
          {#if !unmanaged}<th class="c-act"><span class="sr-only">{t('Actions')}</span></th>{/if}
        </tr>
      </thead>
      <tbody>
        {#if !inv}
          {#each [0, 1, 2, 3, 4] as i (i)}
            <tr class="loading"><td colspan="8"><div class="skeleton bar"></div></td></tr>
          {/each}
        {:else}
          {#each pageRows as r (r.host + '/' + r.type)}
            {@const k = keyOf(r)}
            {@const isOpen = expanded.includes(k)}
            {@const st = stagedFor(staged, r.host, r.type)}
            {@const v = verdict(r)}
            {@const roTag = readOnlyLabel(r)}
            {@const vals = valuesOf(r)}
            <tr
              class="{r.status}{st ? ' staged-' + st.kind : ''}"
              class:owned={owned(r)}
              class:selected={selected === r || (selecting && picked.includes(k)) || (transferring && tpicked.includes(k))}
              class:inert={(selecting && (r.status !== 'foreign' || r.protected)) || (transferring && !pickable(r, transferFrom) && !tpicked.includes(k))}
              tabindex="0"
              onclick={(e) => rowClick(e, r)}
              onkeydown={(e) => rowKey(e, r)}
              aria-label="{fullName(r)} {r.type}, {statusLabel[r.status]}{r.owner ? ', ' + t('owned by {team}', { team: r.owner }) : ''}"
            >
              <td class="c-seal">
                {#if selecting && r.status === 'foreign' && !r.protected}
                  <input type="checkbox" class="pick" checked={picked.includes(k)} onclick={stop} onchange={() => togglePick(r)} aria-label={t('Select {host} {type}', { host: r.host, type: r.type })} />
                {:else if transferring && (pickable(r, transferFrom) || tpicked.includes(k))}
                  <input type="checkbox" class="pick" checked={tpicked.includes(k)} onclick={stop} onchange={() => toggleTransfer(k)} aria-label={t('Select {host} {type} for a transfer', { host: r.host, type: r.type })} />
                {:else}
                  <Seal status={r.status} title={statusLabel[r.status]} />
                {/if}
              </td>
              <td class="c-name">
                <div class="name" title={fullName(r)}>
                  <Host host={r.host} {zone} showZone={false} short />
                  {#if r.protected}
                    <span class="ico" role="img" aria-label={t('Protected')} title={t('Protected by the base policy: no role can change it through the gate, even after adoption.')}><Icon name="lock" size={12} /></span>
                  {/if}
                  {#if roTag}<span class="rotag" title={v.ok ? undefined : v.text}>{roTag}</span>{/if}
                  {#if r.expires_at}<span class="ephemeral" title={t('Ephemeral record, removed automatically')}><Icon name="clock" size={12} /><RelTime iso={r.expires_at} /></span>{/if}
                  <button class="copyname" type="button" onclick={(e) => { stop(e); void copyName(r); }} aria-label={t('Copy {name}', { name: fullName(r) })} title={t('Copy {name}', { name: fullName(r) })}>
                    <Icon name={copiedKey === k ? 'check' : 'copy'} size={12} />
                  </button>
                </div>
              </td>
              <td class="c-type"><span class="type mono">{r.type}</span></td>
              <td class="c-values">
                <ul class="mono" class:open={isOpen} class:alias={!!r.alias}>
                  {#each isOpen ? vals : vals.slice(0, 1) as val (val)}<li title={r.alias ? t('Alias of {target} (hosted zone {id})', { target: r.alias.target, id: r.alias.hosted_zone_id }) : val}>{shortHashes(val)}</li>{/each}
                </ul>
                {#if vals.length > 1}
                  <button class="more" type="button" aria-expanded={isOpen} onclick={(e) => { stop(e); toggleValues(r); }}>
                    {isOpen ? t('Show less') : t('+{n} more', { n: vals.length - 1 })}
                  </button>
                {/if}
                {#if st}
                  <span class="stagedtag {st.kind}">{st.kind === 'delete' ? t('Will be deleted') : t('Will change to {value}', { value: (st.values ?? []).length === 1 ? (st.values?.[0] ?? '') : t('{n} values', { n: (st.values ?? []).length }) }) + (st.ttl !== r.ttl ? ` · TTL ${fmtTTL(st.ttl ?? 0)}` : '')}</span>
                {/if}
              </td>
              <td class="c-ttl mono num">{fmtTTL(r.ttl)}</td>
              <td class="c-owner">
                {#if r.owner}
                  {@const own = owns(r)}
                  <a class="team" class:mine={own.mine} href={teamHref(r.owner)} onclick={stop} title={own.text}><Seal status="managed" size={11} />{r.owner}</a>
                {:else if reservedFor(r)}
                  {@const tb = reservedFor(r)}
                  {#if tb}<a class="team reserved" href={teamHref(tb.team)} onclick={stop} title={owns(r).text}><Icon name="clock" size={11} />{tb.team}</a>{/if}
                {:else}<span class="ro" aria-label={t('No owner')}>—</span>{/if}
              </td>
              <td class="c-custody">
                {#if owned(r) && lastActor(r)}
                  {@const a = lastActor(r)}
                  {#if a}<ActorChip actor={a} quiet />{/if}
                  <span class="when"><RelTime iso={lastAt(r)} /></span>
                {:else if owned(r)}
                  <span class="ro">—</span>
                {:else}
                  <span class="ro">{t('Not managed by the gate')}</span>
                {/if}
              </td>
              {#if !unmanaged}
                <td class="c-act">
                  {#if st}
                    <button class="btn quiet small act" type="button" onclick={(e) => { stop(e); undo(k); }} aria-label={t('Undo the staged change of {host} {type}', { host: r.host, type: r.type })}><Icon name="undo" size={13} />{t('Undo')}</button>
                  {:else if owned(r) && v.ok}
                    <span class="acts">
                      <button class="btn quiet small act" type="button" onclick={(e) => { stop(e); edit(r); }} aria-label={t('Edit {host} {type}', { host: r.host, type: r.type })}>{t('Edit')}</button>
                      <button class="btn quiet small icon act del" type="button" onclick={(e) => { stop(e); remove(r); }} aria-label={t('Delete {host} {type}', { host: r.host, type: r.type })} title={t('Delete (staged, applied after review)')}><Icon name="trash" size={14} /></button>
                    </span>
                  {:else if owned(r)}
                    <span class="acts">
                      {#if !v.ok}<span class="ico" role="img" aria-label={t('Read-only: {text}', { text: owns(r).text })} title={owns(r).text}><Icon name="lock" size={12} /></span>{/if}
                      <button class="btn quiet small act" type="button" onclick={(e) => { stop(e); open(r); }} aria-label={t('Details of {host} {type}', { host: r.host, type: r.type })}>{t('Details')}</button>
                    </span>
                  {:else if adoptAllowed && (r.protected || r.type === 'SOA' || r.read_only)}
                    {@const why = r.protected ? t('Protected by the base policy: it cannot be adopted.') : t('Managed by the DNS provider: it cannot be adopted.')}
                    <button class="btn quiet small act" type="button" aria-disabled="true" onclick={stop} title={why} aria-label={t('Adopt {host} {type}: not possible. {why}', { host: r.host, type: r.type, why })}>{t('Adopt')}</button>
                  {:else if adoptAllowed}
                    <button
                      class="btn quiet small act adopt"
                      type="button"
                      title={t('Adopt this record set: the gate manages it for a team')}
                      onclick={(e) => { stop(e); adoptOne(r); }}
                      aria-label={t('Adopt {host} {type}', { host: r.host, type: r.type })}
                    >{t('Adopt')}</button>
                  {/if}
                </td>
              {/if}
            </tr>
          {:else}
            <tr class="none">
              <td colspan="8">
                <div class="empty">
                  <strong>{t('No record sets match')}</strong>
                  {#if statusF !== 'all' || q || typeF || ownerF}
                    <button class="btn" type="button" onclick={() => setFilter({ status: 'all', q: undefined, type: undefined, owner: undefined })}>{t('Show the whole zone')}</button>
                  {/if}
                </div>
              </td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
  {/if}

  {#if inv && shown.length > PAGE}
    <nav class="pager" aria-label={t('Pages')}>
      <span class="dim"><span class="num">{num((page - 1) * PAGE + 1)}–{num(Math.min(page * PAGE, shown.length))}</span> {t('of')} <span class="num">{num(shown.length)}</span></span>
      <button class="btn" type="button" disabled={page <= 1} onclick={() => goPage(page - 1)}>{t('Previous')}</button>
      <span class="num pos">{t('Page {page} of {pages}', { page, pages })}</span>
      <button class="btn" type="button" disabled={page >= pages} onclick={() => goPage(page + 1)}>{t('Next')}</button>
    </nav>
  {/if}
  </div>

  {#if showForwards}
    <ForwardsSection
      {zone}
      forwards={shownForwards}
      total={forwardSets.length}
      {https}
      loading={!inv}
      {unmanaged}
      canAdd={canAddForward}
      filtered={!!q || !!ownerF}
      {staged}
      {selectedKey}
      {verdict}
      {owns}
      {reservedFor}
      {adoptAllowed}
      pick={forwardPick}
      onopen={open}
      onadd={openForwardForm}
      onedit={edit}
      onremove={remove}
      onundo={undo}
      onadopt={adoptOne}
      onclearfilter={() => setFilter({ q: undefined, owner: undefined })}
    />
  {/if}
{/if}

{#if inv && !unmanaged && tombstones.length}
  <details class="tombs" open={transferring}>
    <summary>{t('Deleted recently, reserved for their team')} <span class="count num">{tombstones.length}</span></summary>
    <p class="dim small">{t('Until a reservation expires, only that team can create or adopt the record set again; another team asks for a transfer of the reservation.')}</p>
    <ul>
      {#each tombstones as tomb (tomb.host + '/' + tomb.type)}
        {@const k = `${tomb.host}/${tomb.type}`}
        <li class:mine={!!me?.teams.includes(tomb.team)}>
          {#if transferring}
            <input type="checkbox" class="pick" checked={tpicked.includes(k)} disabled={!tombPickable(tomb) && !tpicked.includes(k)} onchange={() => toggleTransfer(k)} aria-label={t('Select the reservation of {host} {type} for a transfer', { host: tomb.host, type: tomb.type })} />
          {/if}
          <span class="mono">{tomb.host === '@' ? zone : tomb.host}</span>
          <span class="mono t">{tomb.type}</span>
          <a class="team" href={teamHref(tomb.team)}>{tomb.team}</a>
          <span class="dim">
            {t('deleted')} {#if tomb.deleted_by}{t('by')} <ActorChip actor={tomb.deleted_by} quiet />{/if} <RelTime iso={tomb.deleted_at} /> · {t('reserved until')} <RelTime iso={tomb.expires_at} />
          </span>
        </li>
      {/each}
    </ul>
  </details>
{/if}

{#if transferring}
  <div class="pickbar" role="region" aria-label={t('Transfer selection')}>
    <span class="n"><b class="num">{tpicked.length}</b> {t('selected')}{#if transferFrom}{' '}{t('from team')} <b>{transferFrom}</b>{/if}</span>
    {#if transferSel.error}<span class="selerr">{transferSel.error}</span>
    {:else if !tpicked.length}<span class="dim">{t('Select record sets of one team')}</span>{/if}
    {#if transferFrom || ownerF}
      <button class="btn quiet" type="button" disabled={!shownTransferable.length} onclick={() => (tpicked = [...new Set([...tpicked, ...shownTransferable.map(keyOf)])])}>{t('Select all shown ({n})', { n: shownTransferable.length })}</button>
    {/if}
    {#if tpicked.length}<button class="btn quiet" type="button" onclick={() => (tpicked = [])}>{t('Clear')}</button>{/if}
    <span class="sp"></span>
    <a class="btn quiet link" href={transfersHref({ zone })}>{t('Transfers of this zone')}</a>
    <button class="btn quiet" type="button" onclick={stopTransfer}>{t('Cancel')}</button>
    <button class="btn primary" type="button" disabled={!tpicked.length || !!transferSel.error} onclick={() => (transferOpen = true)}><Icon name="transfer" size={14} />{t('Transfer…')}</button>
  </div>
{/if}

{#if selecting}
  <div class="pickbar" role="region" aria-label={t('Adoption selection')}>
    <span class="n"><b class="num">{picked.length}</b> {t(picked.length === 1 ? 'record set selected' : 'record sets selected')}</span>
    <button class="btn quiet" type="button" disabled={!shownForeign.length} onclick={() => (picked = [...new Set([...picked, ...shownForeign.map(keyOf)])])}>{t('Select all shown ({n})', { n: shownForeign.length })}</button>
    {#if picked.length}<button class="btn quiet" type="button" onclick={() => (picked = [])}>{t('Clear')}</button>{/if}
    <span class="sp"></span>
    <button class="btn quiet" type="button" onclick={() => { selecting = false; picked = []; }}>{t('Cancel')}</button>
    <button class="btn primary" type="button" onclick={() => (adoptOpen = true)}>{picked.length ? t('Adopt…') : t('Adopt by filter…')}</button>
  </div>
{/if}

{#if staged.length && !selecting && !transferring}
  <div class="tray" role="region" aria-label={t('Changes not applied yet')}>
    <span class="n"><b class="num">{staged.length}</b> {t(staged.length === 1 ? 'change not applied yet' : 'changes not applied yet')}</span>
    <ul class="pending">
      {#each staged as c (stagedKey(c))}
        <li class={c.kind}>
          <button class="pick-staged" type="button" disabled={c.kind === 'delete'} onclick={() => editStaged(c)} title={c.kind === 'delete' ? t('Will be deleted') : t('Edit this change')}>
            <span class="sign" aria-hidden="true">{stageSign[c.kind]}</span><span class="mono">{c.host}</span><span class="t" class:mono={!isForward(c)}>{typeLabel(c.type)}</span>
          </button>
          <button class="x" type="button" aria-label={t('Remove the change of {host} {type}', { host: c.host, type: c.type })} title={t('Remove this change')} onclick={() => undo(stagedKey(c))}><Icon name="x" size={12} /></button>
        </li>
      {/each}
    </ul>
    <span class="sp"></span>
    <button class="btn quiet" type="button" onclick={() => (staged = [])}>{t('Discard all')}</button>
    <button class="btn primary" type="button" onclick={() => { router.setParams({ rr: undefined }); reviewOpen = true; }}>{t('Review and apply…')}</button>
  </div>
{/if}

{#if formFor && inv && !unmanaged}
  <RecordForm {zone} {me} existing={existingAfter} editing={formFor.rr} staged={formFor.staged} {tombstones} {onstage} onclose={() => (formFor = null)} />
{/if}

{#if fwdFormFor && inv && !unmanaged}
  <ForwardForm {zone} {me} existing={forwardsAfter} editing={fwdFormFor.rr} staged={fwdFormFor.staged} {tombstones} {https} {onstage} onclose={() => (fwdFormFor = null)} />
{/if}

{#if reviewOpen && inv && !unmanaged}
  <ReviewPanel
    {zone}
    {staged}
    {me}
    {tombstones}
    onclose={() => (reviewOpen = false)}
    onunstage={undo}
    onapplied={() => { staged = []; load(); }}
    onreload={reloadForReview}
  />
{/if}

{#if adoptOpen && inv && !unmanaged}
  <AdoptPanel
    {zone}
    selected={pickedRefs}
    teams={me?.teams ?? []}
    types={adoptTypes}
    initialComment={restored?.comment ?? ''}
    initialFilter={restored ? { hosts: restored.selection.hosts ?? [], types: restored.selection.types ?? [], owner: restored.selection.owner } : undefined}
    onclose={() => { adoptOpen = false; restored = null; if (!selecting) picked = []; }}
    onadopted={onAdopted}
    onforbidden={() => { adoptForbidden = true; selecting = false; picked = []; }}
  />
{/if}

{#if tfOpen && !unmanaged}
  <TerraformPanel {zone} teams={me?.teams ?? []} {owners} onclose={() => { tfOpen = false; router.setParams({ export: undefined }); }} />
{/if}

{#if transferOpen && inv && !unmanaged && transferFrom}
  <TransferPanel {zone} picked={transferRefs} from={transferFrom} {me} onclose={closeTransfer} ondone={onTransferSent} />
{/if}

{#if selected && !selecting && !transferring && !adoptOpen && !formFor && !fwdFormFor && !reviewOpen && !transferOpen}
  {#key selectedKey}
    <RRsetDrawer
      {zone}
      rr={selected}
      onclose={close}
      {unmanaged}
      canCheckPropagation={canCheckPropagation(me, zone, selected.host, selected.type)}
      writable={selectedVerdict?.ok ?? false}
      readOnlyWhy={selectedVerdict && !selectedVerdict.ok ? selectedVerdict.text : ''}
      stagedKind={stagedFor(staged, selected.host, selected.type)?.kind}
      onedit={() => edit(selected)}
      ondelete={() => { remove(selected); close(); }}
      canAdopt={adoptAllowed}
      adoptHint={adoptWhyNot}
      onadopt={() => adoptOne(selected)}
      ownership={owns(selected)}
      reserved={!!reservedFor(selected)}
      ontransfer={selected.owner && pickable(selected) && transferGate.ok ? () => transferOne(selected) : undefined}
    />
  {/key}
{/if}

<style>
  .unmanaged {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--s3) var(--s6);
    margin-bottom: var(--s5);
    padding: var(--s4) var(--s5);
    border: 1px dashed var(--rule-strong);
    border-radius: var(--r-lg);
    background: var(--sheet);
  }
  .utext {
    display: grid;
    gap: var(--s1);
    max-width: 70ch;
  }
  .utext h2 {
    display: inline-flex;
    align-items: center;
    gap: var(--s2);
    font-size: var(--t-lead);
    font-weight: 600;
  }
  .utext p {
    margin: 0;
    color: var(--ink-2);
  }
  .crumbs {
    display: flex;
    gap: var(--s2);
    color: var(--ink-4);
    font-size: 12px;
    margin-bottom: var(--s2);
  }
  .crumbs a {
    color: var(--ink-3);
    text-decoration: none;
  }
  .crumbs a:hover {
    color: var(--seal-ink);
  }
  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    justify-content: space-between;
    gap: var(--s3) var(--s8);
    margin-bottom: var(--s5);
  }
  .title {
    min-width: 0;
  }
  h1 {
    font-size: var(--t-h1);
    letter-spacing: -0.02em;
    font-weight: 600;
    overflow-wrap: anywhere;
  }
  .meta {
    color: var(--ink-3);
    margin-top: var(--s1);
  }
  .meta a {
    color: var(--ink-3);
    text-decoration-color: var(--rule-strong);
    text-underline-offset: 3px;
  }
  .meta a:hover {
    color: var(--seal-ink);
  }
  .summary {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s2);
    padding-bottom: 4px;
  }
  .split {
    color: var(--ink-2);
    font-size: var(--t-lead);
    margin-right: var(--s1);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 0;
    border: 0;
    background: none;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
  }
  .chip.wax {
    color: var(--wax);
  }
  .chip.brass {
    color: var(--brass);
  }
  .chip:hover {
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .access {
    margin-bottom: var(--s5);
    padding: var(--s2) var(--s4);
    border: 1px solid var(--rule-soft);
    border-radius: var(--r-lg);
  }
  .access[open] {
    padding-bottom: var(--s4);
    background: var(--sheet);
  }
  .access summary {
    cursor: pointer;
    color: var(--ink-2);
    font-weight: 500;
    border-radius: var(--r-sm);
  }
  .access[open] summary {
    margin-bottom: var(--s3);
  }
  .dim {
    color: var(--ink-3);
  }

  .filters {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: var(--s3);
    margin-bottom: var(--s3);
  }
  .tabs {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 2px;
    padding: 3px;
    border-radius: var(--r-lg);
    background: var(--well);
    border: 1px solid var(--rule-soft);
  }
  .tab {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 10px;
    border: 0;
    border-radius: 7px;
    background: transparent;
    color: var(--ink-3);
    cursor: pointer;
    font-weight: 500;
    transition:
      background-color 120ms var(--ease-out),
      color 120ms var(--ease-out);
  }
  .tab:hover {
    color: var(--ink);
  }
  .tab[aria-checked='true'] {
    background: var(--sheet-raised);
    color: var(--ink);
    box-shadow: 0 0 0 1px var(--rule);
  }
  .count {
    font-size: 12px;
    color: var(--ink-4);
  }
  .tab.tainted .count,
  .tab.attention .count {
    color: var(--wax);
    font-weight: 600;
  }
  .tab.pending .count {
    color: var(--brass);
    font-weight: 600;
  }
  .right {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s2);
  }
  .search input {
    width: 220px;
  }
  .btn[aria-disabled='true'] {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .btn[aria-disabled='true']:active {
    transform: none;
  }

  .note {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: var(--s2);
    color: var(--ink-3);
    font-size: 13px;
  }
  .note.sent {
    flex-wrap: wrap;
    padding: var(--s2) var(--s3);
    border-radius: var(--r-md);
    background: var(--brass-wash);
    color: var(--ink-2);
  }
  .note.sent .btn {
    margin-left: auto;
    height: 24px;
    padding: 0 6px;
  }
  .tombs {
    margin-top: var(--s4);
    padding: var(--s2) var(--s4);
    border: 1px solid var(--rule-soft);
    border-radius: var(--r-lg);
  }
  .tombs[open] {
    padding-bottom: var(--s3);
    background: var(--sheet);
  }
  .tombs summary {
    cursor: pointer;
    color: var(--ink-2);
    font-weight: 500;
  }
  .tombs .count {
    margin-left: 4px;
    color: var(--ink-3);
    font-weight: 400;
  }
  .tombs .small {
    margin: var(--s2) 0;
    font-size: 12px;
  }
  .tombs ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: 2px;
  }
  .tombs li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px var(--s3);
    padding: 4px 0;
    border-bottom: 1px solid var(--rule-soft);
  }
  .tombs li:last-child {
    border-bottom: 0;
  }
  .tombs .t {
    color: var(--ink-3);
    font-size: 12px;
  }
  .tombs .dim {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
    font-size: 12px;
  }
  .btn.link {
    text-decoration: none;
  }
  .selerr {
    color: var(--wax);
    font-size: 12px;
  }
  .sheet {
    border: 1px solid var(--rule);
    border-radius: var(--r-lg);
    background: var(--sheet);
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
    min-width: 960px;
  }
  .w-seal {
    width: 36px;
  }
  .w-name {
    width: 30%;
  }
  .w-type {
    width: 76px;
  }
  .w-ttl {
    width: 72px;
  }
  .w-owner {
    width: 124px;
  }
  .w-last {
    width: 200px;
  }
  .w-act {
    width: 124px;
  }
  th {
    text-align: left;
    font-size: var(--t-caption);
    font-weight: 500;
    letter-spacing: 0.01em;
    color: var(--ink-3);
    padding: var(--s2) var(--s3);
    border-bottom: 1px solid var(--rule);
    white-space: nowrap;
  }
  td {
    padding: 9px var(--s3);
    border-bottom: 1px solid var(--rule-soft);
    vertical-align: top;
    min-width: 0;
    overflow: hidden;
  }
  tbody tr:last-child td {
    border-bottom: 0;
  }
  tbody tr[tabindex] {
    cursor: pointer;
    transition: background-color 100ms var(--ease-out);
  }
  tbody tr[tabindex]:hover {
    background: var(--rule-soft);
  }
  tbody tr.owned {
    background: color-mix(in srgb, var(--seal-ink-wash) 45%, transparent);
  }
  tbody tr.owned:hover {
    background: var(--seal-ink-wash);
  }
  tbody tr.selected {
    background: var(--seal-ink-wash);
  }
  tbody tr:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }
  .c-seal {
    padding-right: 0;
  }
  .c-seal :global(svg) {
    margin-top: 3px;
  }
  .c-ttl {
    color: var(--ink-3);
  }
  .name {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .name :global(.host) {
    min-width: 0;
    flex: 0 1 auto;
  }
  .ico {
    flex: none;
    color: var(--ink-4);
    cursor: help;
  }
  .ephemeral {
    flex: none;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 12px;
    color: var(--brass);
  }
  .copyname {
    flex: none;
    display: grid;
    place-items: center;
    width: 22px;
    height: 22px;
    margin: -2px 0;
    padding: 0;
    border: 0;
    border-radius: var(--r-sm);
    background: transparent;
    color: var(--ink-3);
    cursor: pointer;
    opacity: 0;
    transition: opacity 120ms var(--ease-out);
  }
  .copyname:hover {
    background: var(--rule-soft);
    color: var(--ink);
  }
  tr:hover .copyname,
  tr:focus-within .copyname,
  .copyname:focus-visible {
    opacity: 1;
  }
  .type {
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-2);
  }
  .c-values ul {
    list-style: none;
    margin: 0;
    padding: 0;
    color: var(--ink-2);
    min-width: 0;
  }
  .c-values li {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .more {
    padding: 0;
    border: 0;
    background: none;
    color: var(--seal-ink);
    font-size: 12px;
    cursor: pointer;
    border-radius: var(--r-sm);
  }
  .more:hover {
    text-decoration: underline;
    text-underline-offset: 2px;
  }
  .team {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 100%;
    height: 20px;
    padding: 0 7px 0 5px;
    border-radius: 6px;
    background: var(--pencil-wash);
    color: var(--ink-2);
    font-size: 12px;
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    text-decoration: none;
  }
  .team.mine {
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
  }
  .team.reserved {
    background: transparent;
    box-shadow: inset 0 0 0 1px var(--rule-strong);
    color: var(--ink-3);
    font-weight: 500;
  }
  a.team:hover {
    text-decoration: underline;
    text-underline-offset: 2px;
  }
  .ro {
    color: var(--ink-4);
    font-size: 12px;
  }
  .c-custody {
    font-size: 13px;
  }
  .when {
    display: block;
    margin: 2px 0 0 26px;
    color: var(--ink-4);
    font-size: 12px;
  }
  .c-act {
    text-align: right;
    padding-top: 5px;
    padding-bottom: 5px;
  }
  .btn.small {
    height: 26px;
    padding: 0 var(--s2);
    font-size: 13px;
  }
  .act {
    color: var(--ink-3);
  }
  tr:hover .act,
  tr:focus-within .act {
    color: var(--seal-ink);
  }
  tr.foreign td {
    color: var(--ink-3);
  }
  tr.foreign :global(.label),
  tr.foreign .type {
    color: var(--ink-3);
  }
  tr.tainted .c-name :global(.label),
  tr.missing .c-name :global(.label) {
    color: var(--wax);
  }
  tr.missing .c-values li {
    text-decoration: line-through;
    text-decoration-color: var(--rule-strong);
  }
  tr.none td,
  tr.loading td {
    overflow: visible;
  }
  .empty .btn {
    margin-top: var(--s3);
  }
  .bar {
    height: 16px;
  }
  .btn.on {
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
    border-color: color-mix(in srgb, var(--seal-ink) 30%, transparent);
  }
  tbody tr.inert {
    opacity: 0.4;
    cursor: default;
  }
  .pick {
    width: 15px;
    height: 15px;
    margin: 1px 0 0;
    accent-color: var(--seal-ink);
    cursor: pointer;
  }
  .pager {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-end;
    gap: var(--s2) var(--s3);
    margin-top: var(--s3);
  }
  .pager .dim {
    margin-right: auto;
  }
  .pos {
    color: var(--ink-3);
  }
  .pickbar {
    position: sticky;
    bottom: var(--s4);
    z-index: 5;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s2);
    margin-top: var(--s4);
    padding: var(--s2) var(--s2) var(--s2) var(--s4);
    border-radius: var(--r-lg);
    background: var(--sheet-raised);
    border: 1px solid var(--rule);
    box-shadow: var(--lift);
    animation: rise 200ms var(--ease-out);
  }
  .pickbar .n {
    color: var(--ink-2);
  }
  .pickbar .sp {
    flex: 1;
  }
  .btn.primary {
    background: var(--seal-ink);
    color: var(--sheet);
    border-color: transparent;
  }
  .acts {
    display: inline-flex;
    align-items: center;
    justify-content: flex-end;
    gap: 2px;
  }
  .acts .ico {
    margin-right: 4px;
  }
  .btn.small.icon {
    width: 26px;
    padding: 0;
  }
  tr:hover .act.del,
  tr:focus-within .act.del {
    color: var(--wax);
  }
  .rotag {
    flex: none;
    height: 17px;
    padding: 0 5px;
    border-radius: 4px;
    background: var(--pencil-wash);
    color: var(--ink-3);
    font-size: 11px;
    line-height: 17px;
    cursor: help;
  }
  .c-values ul.alias li {
    color: var(--ink-3);
  }
  .stagedtag {
    display: inline-block;
    max-width: 100%;
    margin-top: 3px;
    padding: 0 6px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 500;
    line-height: 18px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    background: var(--brass-wash);
    color: var(--brass);
  }
  .stagedtag.delete {
    background: var(--wax-wash);
    color: var(--wax);
  }
  tr.staged-delete .c-values li,
  tr.staged-delete .c-name :global(.label) {
    text-decoration: line-through;
    text-decoration-color: color-mix(in srgb, var(--wax) 55%, transparent);
  }
  tbody tr.staged-update,
  tbody tr.staged-delete {
    box-shadow: inset 3px 0 0 var(--brass);
  }
  tbody tr.staged-delete {
    box-shadow: inset 3px 0 0 var(--wax);
  }
  .tray {
    position: sticky;
    bottom: var(--s4);
    z-index: 5;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s2);
    margin-top: var(--s4);
    padding: var(--s2) var(--s2) var(--s2) var(--s4);
    border-radius: var(--r-lg);
    background: var(--sheet-raised);
    border: 1px solid color-mix(in srgb, var(--brass) 35%, var(--rule));
    box-shadow: var(--lift);
    animation: rise 200ms var(--ease-out);
  }
  .tray .n {
    color: var(--ink-2);
  }
  .tray .sp {
    flex: 1;
  }
  .tray .pending {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin: 0;
    padding: 0;
    list-style: none;
    min-width: 0;
  }
  .tray .pending li {
    display: inline-flex;
    align-items: center;
    height: 24px;
    border-radius: 6px;
    background: var(--well);
    border: 1px solid var(--rule-soft);
    font-size: 12px;
    max-width: 260px;
  }
  .pick-staged {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
    height: 100%;
    padding: 0 4px 0 7px;
    border: 0;
    background: none;
    color: var(--ink-2);
    cursor: pointer;
  }
  .pick-staged:disabled {
    cursor: default;
  }
  .pick-staged .mono {
    font-size: 12px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .pick-staged .t {
    flex: none;
    color: var(--ink-3);
    font-weight: 600;
  }
  .sign {
    font-weight: 700;
    color: var(--stamp);
  }
  .update .sign {
    color: var(--brass);
  }
  .delete .sign {
    color: var(--wax);
  }
  .tray .pending .x {
    display: grid;
    place-items: center;
    width: 20px;
    height: 100%;
    padding: 0;
    border: 0;
    background: none;
    color: var(--ink-4);
    cursor: pointer;
  }
  .tray .pending .x:hover {
    color: var(--ink);
  }
  /* Kamorion look (look.brand === 'kamorion'): header, one card for filters and table. */
  .khead {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    justify-content: space-between;
    gap: var(--s3) var(--s4);
    margin-bottom: 22px;
  }
  .khead .eyebrow {
    margin: 0 0 var(--s1);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--accent);
  }
  .khead h1 {
    color: var(--seal-ink);
    font-weight: 700;
    letter-spacing: -0.025em;
  }
  .khead .lead {
    margin: 6px 0 0;
    font-size: 14.5px;
    color: var(--ink-3);
  }
  /* --k-soft: the mockup's panel2, a shade off the card in both themes */
  .kcard {
    --k-soft: var(--well);
    --k-rowhover: color-mix(in srgb, var(--k-soft) 60%, var(--sheet));
    margin-bottom: var(--s6);
    padding-top: 20px;
    background: var(--sheet);
    border-radius: 16px;
    box-shadow: var(--lift);
  }
  :global(:root[data-theme='dark']) .kcard {
    --k-soft: var(--sheet-raised);
  }
  .ktools {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    padding: 0 24px 18px;
  }
  .ktools .field {
    height: 40px;
    border-radius: 10px;
    border-color: transparent;
    background: var(--k-soft);
  }
  .ktools .search {
    flex: 1;
    min-width: 240px;
    padding-left: 13px;
    color: var(--ink-3);
  }
  .ktools .search input {
    width: 100%;
    color: var(--ink);
  }
  .kcheck {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    color: var(--ink-2);
    cursor: help;
  }
  .kcheck input {
    accent-color: var(--accent);
  }
  .kmore {
    margin-left: auto;
  }
  .kcard :global(.kebab > .btn) {
    width: 34px;
    height: 34px;
    border: 0;
    border-radius: 10px;
    color: var(--ink-3);
  }
  .kmore :global(.kebab > .btn) {
    width: 40px;
    height: 40px;
    background: var(--k-soft);
  }
  .kcard :global(.kebab > .btn:hover),
  .kcard :global(.kebab > .btn[aria-expanded='true']) {
    background: var(--k-soft);
    color: var(--ink);
  }
  .kcard .note {
    margin: 0 24px var(--s3);
  }
  /* visible overflow: the row menus open past the last rows */
  .kcard .sheet {
    border: 0;
    border-top: 1px solid var(--rule-soft);
    border-radius: 0;
    background: transparent;
    overflow: visible;
  }
  .ktable {
    min-width: 0;
  }
  .w-ktype {
    width: 90px;
  }
  .w-kttl {
    width: 70px;
  }
  .w-kact {
    width: 56px;
  }
  .ktable th {
    padding: 10px 16px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--ink-3);
    background: none;
    border-bottom-color: var(--rule-soft);
  }
  .ktable td {
    padding: 14px 16px;
    vertical-align: middle;
  }
  .ktable tbody tr.owned {
    background: transparent;
  }
  .ktable tbody tr[tabindex]:hover {
    background: var(--k-rowhover);
  }
  .ktable tbody tr.selected,
  .ktable tbody tr.selected:hover {
    background: var(--seal-ink-wash);
  }
  .tchip {
    display: inline-block;
    min-width: 52px;
    padding: 3px 8px;
    border-radius: 8px;
    background: var(--k-soft);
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
  .rn {
    display: flex;
    align-items: center;
    min-width: 0;
    font-size: 14px;
    font-weight: 600;
  }
  .rn .nm {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .rn .ico {
    display: inline-flex;
    margin-right: 6px;
  }
  .rn .apex {
    margin-left: 4px;
    font-size: 12.5px;
    font-weight: 400;
    color: var(--ink-3);
  }
  .rn .ephemeral {
    margin-left: 6px;
    font-weight: 400;
  }
  .kchips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 6px;
  }
  .st {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 11.5px;
    white-space: nowrap;
  }
  .st.foreign,
  .st.prot {
    background: var(--pencil-wash);
    color: var(--ink-3);
  }
  .st.tainted,
  .st.pending {
    background: var(--brass-wash);
    color: var(--brass);
  }
  .st.missing {
    background: var(--wax-wash);
    color: var(--wax);
  }
  .st.alias {
    background: var(--seal-ink-wash);
    color: var(--accent);
  }
  .ktable .c-values ul {
    font-size: 12.5px;
  }
  .ktable .more {
    font-size: 12px;
    color: var(--ink-3);
  }
  .ktable .c-ttl {
    font-size: 12.5px;
    color: var(--ink-3);
    white-space: nowrap;
  }
  .ktable tr.kedit-row td {
    padding: 0;
  }
  .ktable td.c-act {
    overflow: visible;
    padding-top: 8px;
    padding-bottom: 8px;
    text-align: right;
  }
  .kcard .pager {
    margin-top: 0;
    padding: var(--s3) 24px;
    border-top: 1px solid var(--rule-soft);
  }
  @media (max-width: 900px) {
    .search input {
      width: 160px;
    }
  }
  @media (max-width: 720px) {
    .search {
      flex: 1 1 100%;
    }
    .search input {
      width: 100%;
    }
    table {
      min-width: 0;
      table-layout: auto;
    }
    colgroup,
    thead {
      display: none;
    }
    tbody tr {
      display: grid;
      grid-template-columns: 22px minmax(0, 1fr) auto;
      grid-template-areas:
        'seal name type'
        '. values values'
        '. owner custody';
      gap: 6px var(--s2);
      padding: var(--s3);
      border-bottom: 1px solid var(--rule-soft);
    }
    tbody tr:last-child {
      border-bottom: 0;
    }
    td {
      display: block;
      padding: 0;
      border: 0;
      width: auto;
    }
    .c-seal {
      grid-area: seal;
    }
    .c-name {
      grid-area: name;
    }
    .c-type {
      grid-area: type;
      text-align: right;
    }
    .c-values {
      grid-area: values;
    }
    .c-ttl {
      display: none;
    }
    .c-owner {
      grid-area: owner;
      font-size: 12px;
    }
    .c-custody {
      grid-area: custody;
      justify-self: end;
      text-align: right;
      min-width: 0;
    }
    /* the row opens the details, where adoption is offered too */
    .c-act {
      display: none;
    }
    .copyname {
      opacity: 1;
    }
    .when {
      margin-left: 0;
    }
    tr.loading,
    tr.none {
      display: block;
    }
    .ktable td {
      padding: 0;
    }
    .ktable tbody tr {
      grid-template-columns: minmax(0, 1fr) auto;
      grid-template-areas:
        'name type'
        'values values';
      padding: var(--s3) var(--s4);
    }
    .ktable td:first-child {
      grid-area: type;
    }
  }
</style>
