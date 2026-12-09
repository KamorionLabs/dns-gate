<script lang="ts">
  import type { Me } from '../lib/types';
  import { router, href, connectHref, teamsHref, zoneHref, journalHref, policyHref } from '../lib/router.svelte';
  import { inbox } from '../lib/inbox.svelte';
  import { applyTheme, initialTheme, type Theme } from '../lib/theme';
  import { categoryLabel } from '../lib/labels';
  import { usingFixtures } from '../lib/api';
  import { describePermissions } from '../lib/permissions';
  import { identityLabel } from '../lib/identity';
  import Icon from './Icon.svelte';
  import Seal from './Seal.svelte';
  import { t } from '../lib/i18n';
  import { look } from '../lib/look.svelte';

  let { me }: { me: Me | null } = $props();
  let theme = $state<Theme>(initialTheme());
  let open = $state(false);

  function toggleTheme() {
    theme = theme === 'dark' ? 'light' : 'dark';
    applyTheme(theme, true);
  }

  const section = $derived(
    router.route.name === 'journal' || router.route.name === 'connect'
      ? router.route.name
      : router.route.name === 'policy' || router.route.name === 'proposal'
        ? 'policy'
        : ['teams', 'team', 'transfers', 'transfer'].includes(router.route.name)
          ? 'teams'
          : 'zones',
  );
  $effect(() => {
    if (me) void inbox.load();
  });

  // Kamorion: where the page sits, as in the mockup ("Homebox / homebox.fr / Records").
  const crumbs = $derived.by(() => {
    const root = { label: me?.ui?.instance_name ?? 'DNS Gate', to: href('/') };
    const r = router.route;
    if (r.name === 'zone') return [root, { label: r.zone, to: zoneHref(r.zone) }, { label: t('Records'), to: zoneHref(r.zone) }];
    if (r.name === 'journal') return [root, { label: t('Activity'), to: journalHref() }];
    if (r.name === 'connect') return [root, { label: t('Connect'), to: connectHref() }];
    if (['teams', 'team', 'transfers', 'transfer'].includes(r.name)) return [root, { label: t('Teams'), to: teamsHref() }];
    if (r.name === 'policy' || r.name === 'proposal') return [root, { label: t('Members and rights'), to: policyHref() }];
    return [root];
  });
  const can = $derived(describePermissions(me?.permissions ?? []));
  const initials = $derived(
    (me?.name ?? '?')
      .replace(/@.*/, '')
      .split(/[.\-_ ]/)
      .filter(Boolean)
      .slice(0, 2)
      .map((p) => p[0]?.toUpperCase())
      .join(''),
  );

  function closeOnOutside(e: MouseEvent) {
    if (!(e.target as HTMLElement).closest('.who')) open = false;
  }
</script>

<svelte:window onclick={closeOnOutside} onkeydown={(e) => e.key === 'Escape' && (open = false)} />

<header class="bar">
  <div class="inner" class:wide={look.brand === 'kamorion'}>
    {#if look.brand === 'kamorion'}
      <a class="kbrand" href={href('/')}>
        <span class="t"><img class="logo" src="{import.meta.env.BASE_URL}kamorion-logo.png" alt="" width="22" height="22" />DNS Kamorion</span>
        {#if me?.ui?.instance_name}<span class="inst">{t('{name} instance', { name: me.ui.instance_name })}</span>{/if}
      </a>
      <nav class="crumbs" aria-label={t('You are here')}>
        {#each crumbs as c, i (i)}
          {#if i}<span aria-hidden="true">/</span>{/if}
          {#if i === crumbs.length - 1}<b aria-current="page">{c.label}</b>{:else}<a href={c.to}>{c.label}</a>{/if}
        {/each}
      </nav>
    {:else}
      <a class="mark" href={href('/')}>
        <Seal status="managed" size={18} />
        <span class="word">dns<span class="dim">-gate</span></span>
      </a>
      {#if me?.ui?.instance_name}<span class="instance">{t('{name} instance', { name: me.ui.instance_name })}</span>{/if}
    {/if}

    <nav aria-label={t('Sections')} class:sided={look.brand === 'kamorion'}>
      <a href={href('/')} aria-current={section === 'zones' ? 'page' : undefined}>{t('Zones')}</a>
      <a href={href('/journal')} aria-current={section === 'journal' ? 'page' : undefined}>{t('Journal')}</a>
      <a href={teamsHref()} aria-current={section === 'teams' ? 'page' : undefined} title={inbox.count ? t(inbox.count === 1 ? '{n} transfer waiting for your decision' : '{n} transfers waiting for your decision', { n: inbox.count }) : undefined}>
        {t('Teams')}{#if inbox.count}<span class="dot" aria-label={t(inbox.count === 1 ? '{n} transfer waiting for your decision' : '{n} transfers waiting for your decision', { n: inbox.count })}></span>{/if}
      </a>
      <a href={href('/policy')} aria-current={section === 'policy' ? 'page' : undefined}>{t('Policy')}</a>
      <a href={connectHref()} aria-current={section === 'connect' ? 'page' : undefined}>{t('Connect')}</a>
    </nav>

    <div class="tools">
      {#if usingFixtures}<span class="demo" title={t('Fixture data, no backend')}>{t('Demo data')}</span>{/if}
      <button class="btn quiet icon" type="button" onclick={toggleTheme} aria-label={t(theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme')}>
        <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
      </button>
      {#if me}
        <div class="who">
          <button class="avatar" type="button" aria-haspopup="true" aria-expanded={open} onclick={() => (open = !open)}>
            <span class="initials">{initials}</span>
            <span class="me-name">{identityLabel(me).label}</span>
            <Icon name="chevron" size={14} />
          </button>
          {#if open}
            <div class="menu" role="menu">
              <div class="menu-head">
                <strong>{identityLabel(me).label}</strong>
                <span class="mono sub">{me.subject}</span>
                <span class="eyebrow">{categoryLabel[me.category]}</span>
              </div>
              <dl>
                <dt class="eyebrow">{t('Teams')}</dt>
                <dd>{#each me.teams as tm (tm)}<span class="tag" title={tm === me.default_team ? t('Default team: new record sets go to it') : undefined}>{tm}{#if tm === me.default_team && me.teams.length > 1} · {t('default')}{/if}</span>{:else}<span class="sub">{t('none')}</span>{/each}</dd>
                {#if me.groups?.length}
                  <dt class="eyebrow">{t('Groups')}</dt>
                  <dd>{#each me.groups as g (g)}<span class="tag role">{g}</span>{/each}</dd>
                {/if}
                <dt class="eyebrow">{t('Roles')}</dt>
                <dd>{#each me.roles as r (r)}<span class="tag role">{r}</span>{:else}<span class="sub">{t('none')}</span>{/each}</dd>
              </dl>
              {#if me.permissions}
                <div class="can">
                  <p class="eyebrow">{t('What you can do')}</p>
                  <ul>
                    {#each can as c (c)}<li>{c}</li>{:else}<li class="sub">{t('Nothing yet: ask a policy administrator for a role.')}</li>{/each}
                  </ul>
                </div>
              {/if}
              <a class="item" role="menuitem" href={connectHref()} onclick={() => (open = false)}><Icon name="arrow" size={14} /> {t('Connect your tools')}</a>
              <form method="post" action="/auth/logout">
                <button class="item signout" type="submit" role="menuitem"><Icon name="logout" size={14} /> {t('Sign out')}</button>
              </form>
            </div>
          {/if}
        </div>
      {/if}
    </div>
  </div>
</header>

<style>
  .bar {
    position: sticky;
    top: 0;
    z-index: 10;
    background: color-mix(in srgb, var(--paper) 88%, transparent);
    backdrop-filter: saturate(1.4) blur(10px);
    border-bottom: 1px solid var(--rule);
  }
  .inner {
    max-width: var(--page-max);
    margin: 0 auto;
    height: 52px;
    padding: 0 var(--s6);
    display: flex;
    align-items: center;
    gap: var(--s8);
  }
  .mark {
    display: inline-flex;
    align-items: center;
    gap: var(--s2);
    text-decoration: none;
    color: var(--seal-ink);
  }
  .word {
    font-family: var(--font-record);
    font-weight: 600;
    font-size: 13px;
    color: var(--ink);
  }
  .dim {
    color: var(--ink-3);
    font-weight: 500;
  }
  .logo {
    display: block;
  }
  :global(:root[data-theme='dark']) .logo {
    background: #fff;
    border-radius: 6px;
    padding: 2px;
  }
  .instance {
    margin-left: calc(-1 * var(--s5));
    font-size: var(--t-caption);
    font-weight: 500;
    color: var(--ink-3);
    background: var(--well);
    border-radius: 999px;
    padding: 3px 10px;
    white-space: nowrap;
  }
  /* Kamorion: the sidebar holds the sections on wide screens; measures of the mockup. */
  :global(:root[data-brand='kamorion']) .bar {
    background: var(--sheet);
    backdrop-filter: none;
    border-bottom: 0;
    box-shadow: 0 1px 0 var(--rule);
  }
  .inner.wide {
    position: relative;
    max-width: none;
    height: 60px;
    padding: 0 20px;
    gap: 16px;
  }
  .kbrand {
    display: flex;
    flex-direction: column;
    min-width: 200px;
    line-height: 1.15;
    text-decoration: none;
  }
  .kbrand .t {
    display: flex;
    align-items: center;
    gap: 8px;
    font-weight: 700;
    font-size: 15px;
    letter-spacing: -0.01em;
    color: var(--seal-ink);
    white-space: nowrap;
  }
  .kbrand .inst {
    margin-top: 2px;
    padding-left: 30px;
    font-size: 12px;
    color: var(--ink-3);
    white-space: nowrap;
  }
  nav.crumbs {
    height: auto;
    position: absolute;
    left: 50%;
    transform: translateX(-50%);
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 14px;
    border-radius: 999px;
    background: var(--well);
    font-size: 13px;
    color: var(--ink-3);
    white-space: nowrap;
  }
  nav.crumbs a {
    display: inline;
    padding: 0;
    color: var(--ink-3);
    text-decoration: none;
  }
  nav.crumbs a:hover {
    color: var(--accent, var(--seal-ink));
  }
  .crumbs b {
    color: var(--ink);
    font-weight: 500;
  }
  @media (max-width: 1200px) {
    nav.crumbs {
      display: none;
    }
  }
  .inner.wide .tools > .btn.icon {
    width: 34px;
    height: 34px;
    border: 1px solid var(--rule);
    border-radius: 12px;
    background: var(--sheet);
    color: var(--ink-2);
  }
  .inner.wide .avatar {
    height: 36px;
    gap: 10px;
    padding: 4px 8px 4px 4px;
    border: 1px solid var(--rule);
    border-radius: 12px;
    background: var(--sheet);
  }
  .inner.wide .initials {
    width: 26px;
    height: 26px;
  }
  .inner.wide .me-name {
    font-size: 13px;
    font-weight: 500;
    color: var(--ink);
  }
  @media (min-width: 901px) {
    nav.sided {
      display: none;
    }
    .inner.wide .tools {
      margin-left: auto;
    }
  }
  nav {
    display: flex;
    gap: var(--s1);
    height: 100%;
  }
  nav a {
    display: inline-flex;
    align-items: center;
    padding: 0 var(--s3);
    text-decoration: none;
    color: var(--ink-3);
    font-weight: 500;
    position: relative;
    transition: color 120ms var(--ease-out);
  }
  nav a:hover {
    color: var(--ink);
  }
  nav a[aria-current='page'] {
    color: var(--ink);
  }
  nav .dot {
    width: 6px;
    height: 6px;
    margin-left: 5px;
    border-radius: 50%;
    background: var(--brass);
  }
  nav a[aria-current='page']::after {
    content: '';
    position: absolute;
    left: var(--s3);
    right: var(--s3);
    bottom: -1px;
    height: 2px;
    border-radius: 1px;
    background: var(--seal-ink);
  }
  .tools {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: var(--s2);
  }
  .demo {
    font-size: var(--t-caption);
    font-weight: 500;
    color: var(--brass);
    background: var(--brass-wash);
    padding: 2px 8px;
    border-radius: 6px;
  }
  .who {
    position: relative;
  }
  .avatar {
    display: inline-flex;
    align-items: center;
    gap: var(--s2);
    height: 32px;
    padding: 0 var(--s2) 0 4px;
    border: 1px solid transparent;
    border-radius: 16px;
    background: transparent;
    cursor: pointer;
    color: var(--ink-2);
  }
  .avatar:hover,
  .avatar[aria-expanded='true'] {
    background: var(--rule-soft);
    color: var(--ink);
  }
  .initials {
    display: grid;
    place-items: center;
    width: 24px;
    height: 24px;
    border-radius: 50%;
    background: var(--seal-ink);
    color: var(--sheet);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.02em;
  }
  .me-name {
    max-width: 180px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .menu {
    position: absolute;
    right: 0;
    top: calc(100% + 6px);
    width: 320px;
    padding: var(--s4);
    background: var(--sheet-raised);
    border-radius: var(--r-lg);
    box-shadow: var(--lift);
    border: 1px solid var(--rule);
    transform-origin: top right;
    animation: pop 160ms var(--ease-out);
  }
  @keyframes pop {
    from {
      opacity: 0;
      transform: scale(0.96);
    }
  }
  .menu-head {
    display: grid;
    gap: 2px;
    padding-bottom: var(--s3);
    border-bottom: 1px solid var(--rule-soft);
  }
  .sub {
    color: var(--ink-3);
    font-size: 12px;
    word-break: break-all;
  }
  dl {
    margin: var(--s3) 0;
    display: grid;
    gap: var(--s2);
  }
  dd {
    margin: 0;
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .tag {
    font-size: 12px;
    padding: 1px 8px;
    border-radius: 6px;
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
    font-weight: 500;
  }
  .tag.role {
    background: var(--rule-soft);
    color: var(--ink-2);
    font-family: var(--font-record);
    font-size: 12px;
  }
  .can {
    display: grid;
    gap: var(--s1);
    padding: var(--s3) 0;
    margin-bottom: var(--s2);
    border-top: 1px solid var(--rule-soft);
    border-bottom: 1px solid var(--rule-soft);
  }
  .can ul {
    margin: 0;
    padding: 0;
    list-style: none;
    display: grid;
    gap: 3px;
    max-height: 220px;
    overflow: auto;
  }
  .can li {
    position: relative;
    padding-left: 12px;
    color: var(--ink-2);
    font-size: 13px;
    line-height: 1.45;
  }
  .can li::before {
    content: '';
    position: absolute;
    left: 2px;
    top: 0.6em;
    width: 4px;
    height: 4px;
    border-radius: 50%;
    background: var(--seal-ink);
  }
  .can li.sub::before {
    display: none;
  }
  .item {
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: var(--s2);
    margin: 0 calc(var(--s2) * -1);
    border-radius: var(--r-md);
    text-decoration: none;
    color: var(--ink-2);
  }
  .item:hover {
    background: var(--rule-soft);
    color: var(--seal-ink);
  }
  .signout {
    width: calc(100% + var(--s2) * 2);
    margin-bottom: calc(var(--s2) * -1);
    border: 0;
    background: none;
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  .signout:hover {
    color: var(--wax);
  }
  @media (max-width: 720px) {
    .inner {
      gap: var(--s3);
      padding: 0 var(--s4);
    }
    .word .dim,
    .me-name,
    .demo,
    .instance,
    .kbrand .inst {
      display: none;
    }
  }
  @media (max-width: 480px) {
    .inner {
      gap: var(--s2);
    }
    .word,
    .kbrand,
    .avatar :global(.icon) {
      display: none;
    }
    nav {
      min-width: 0;
      overflow-x: auto;
      scrollbar-width: none;
    }
    nav a {
      padding: 0 var(--s2);
      white-space: nowrap;
    }
    nav a[aria-current='page']::after {
      left: var(--s2);
      right: var(--s2);
      bottom: 0;
    }
  }
</style>
