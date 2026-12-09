<script lang="ts">
  import { api } from './lib/api';
  import type { Me } from './lib/types';
  import { router } from './lib/router.svelte';
  import Header from './components/Header.svelte';
  import Footer from './components/Footer.svelte';
  import ZonesView from './views/ZonesView.svelte';
  import ZoneView from './views/ZoneView.svelte';
  import JournalView from './views/JournalView.svelte';
  import ConnectView from './views/ConnectView.svelte';
  import PolicyOverview from './views/PolicyOverview.svelte';
  import PolicyEdit from './views/PolicyEdit.svelte';
  import ProposalsView from './views/ProposalsView.svelte';
  import ProposalView from './views/ProposalView.svelte';
  import SimulatorView from './views/SimulatorView.svelte';
  import TeamsView from './views/TeamsView.svelte';
  import TeamView from './views/TeamView.svelte';
  import TransfersView from './views/TransfersView.svelte';
  import TransferView from './views/TransferView.svelte';

  import Sidebar from './components/Sidebar.svelte';
  import { look, setBrand } from './lib/look.svelte';
  import { locale, setLocale } from './lib/i18n';

  let me = $state<Me | null>(null);
  // Bumped when /me brings another language: texts are rendered again in it.
  let lang = $state(locale());
  $effect(() => {
    api
      .me()
      .then((m) => {
        if (m.ui) {
          setBrand(m.ui.theme);
          setLocale(m.ui.locale);
          lang = locale();
        }
        look.known = true;
        me = m;
      })
      .catch(() => {
        look.known = true;
        me = null;
      });
  });
</script>

{#key lang}
<Header {me} />

<div class="shell" class:side={look.brand === 'kamorion'}>
{#if look.brand === 'kamorion'}<Sidebar />{/if}
<main>
  {#if router.route.name === 'zone'}
    {#key router.route.zone}<ZoneView zone={router.route.zone} />{/key}
  {:else if router.route.name === 'journal'}
    <JournalView />
  {:else if router.route.name === 'connect'}
    <ConnectView />
  {:else if router.route.name === 'teams'}
    <TeamsView />
  {:else if router.route.name === 'team'}
    {#key router.route.team}<TeamView team={router.route.team} />{/key}
  {:else if router.route.name === 'transfers'}
    <TransfersView />
  {:else if router.route.name === 'transfer'}
    {#key router.route.id}<TransferView id={router.route.id} />{/key}
  {:else if router.route.name === 'proposal'}
    {#key router.route.id}<ProposalView id={router.route.id} />{/key}
  {:else if router.route.name === 'policy'}
    {#if router.route.tab === 'edit'}<PolicyEdit />
    {:else if router.route.tab === 'proposals'}<ProposalsView />
    {:else if router.route.tab === 'simulate'}<SimulatorView />
    {:else}<PolicyOverview />{/if}
  {:else}
    <ZonesView />
  {/if}
</main>
</div>

{#if look.brand !== 'kamorion'}<Footer />{/if}
{/key}

<style>
  :global(#app) {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }
  .shell {
    flex: 1;
    display: flex;
  }
  /* Kamorion: a navigation column on the left, the page beside it. */
  .shell.side main {
    max-width: 1280px;
    min-width: 0;
    margin: 0;
    padding: 32px 40px 60px;
  }
  main {
    flex: 1;
    width: 100%;
    max-width: var(--page-max);
    margin: 0 auto;
    padding: var(--s8) var(--s6) var(--s10);
  }
  @media (max-width: 720px) {
    main,
    .shell.side main {
      padding: var(--s5) var(--s4) var(--s8);
    }
  }
</style>
