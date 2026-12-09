<script lang="ts">
  import { api } from '../lib/api';
  import type { Connect, IssuedToken, Me, ZoneSummary } from '../lib/types';
  import TokenAction from '../components/TokenAction.svelte';
  import { canWriteZone } from '../lib/rights';
  import { router } from '../lib/router.svelte';
  import {
    CLAUDE_DESKTOP_EXTENSION_PATH,
    TOKEN_COMMAND_PLACEHOLDER,
    claudeCodeCommand,
    curlCommand,
    desktopConfig,
    loginCommand,
    TOKEN_ENV,
    terraformProvider,
    tokenCommand,
  } from '../lib/connect';
  import { t } from '../lib/i18n';
  import CopyText from '../components/CopyText.svelte';
  import HclBlock from '../components/HclBlock.svelte';
  import Icon from '../components/Icon.svelte';
  import ConnectedApps from '../components/ConnectedApps.svelte';

  let info = $state<Connect | null>(null);
  let error = $state<string | null>(null);

  // The examples use a zone the user can write in, when there is one.
  let zones = $state<ZoneSummary[]>([]);
  // A token issued here stays shown while the page is open, across tabs.
  let token = $state<IssuedToken | null>(null);
  let me = $state<Me | null>(null);

  $effect(() => {
    api
      .connect()
      .then((c) => (info = c))
      .catch((e: Error) => (error = e.message));
    api.zones().then((z) => (zones = z)).catch(() => {});
    api.me().then((m) => (me = m)).catch(() => {});
  });

  const managedZones = $derived(zones.filter((z) => !z.unmanaged));
  const exampleZone = $derived(
    (managedZones.find((z) => canWriteZone(me, z.zone) && !!me?.permissions) ?? managedZones[0])?.zone ?? 'example.com',
  );

  // Claude Desktop first: the extension is the easiest path for most people.
  const tabs = [
    { key: 'desktop', label: 'Claude Desktop' },
    { key: 'claude-code', label: 'Claude Code' },
    { key: 'terraform', label: 'Terraform / OpenTofu' },
    { key: 'api', label: 'API' },
    { key: 'apps', label: 'Connected applications' },
  ] as const;
  const tab = $derived(tabs.find((x) => x.key === router.params.get('tab'))?.key ?? 'desktop');
  const entra = $derived(info?.issuer?.kind === 'entra');
  // A translated sentence cut around its {slots}: the markup of each slot stays in the template.
  const parts = (en: string) => t(en).split(/\{\w+\}/);
  const mcpState = $derived(!info?.mcp.enabled ? t('Disabled') : info.mcp.allow_writes ? t('Read and write') : t('Read-only'));
</script>

<header class="head">
  <p class="eyebrow">{t('Connect')}</p>
  <h1>{t('Use the gate from your assistant, Terraform or scripts')}</h1>
  <p class="meta">{t('Every snippet below is filled in for this gate. You sign in as yourself: the gate applies your permissions, nothing more.')}</p>
</header>

{#if error}
  <div class="empty"><strong>{t('Connection details could not be loaded')}</strong>{error}</div>
{:else if !info}
  <div class="skeleton block"></div>
{:else}
  <div class="tabs" role="tablist" aria-label={t('Tool')}>
    {#each tabs as tb (tb.key)}
      <button role="tab" type="button" aria-selected={tab === tb.key} onclick={() => router.setParams({ tab: tb.key === 'desktop' ? undefined : tb.key })}>
        {t(tb.label)}{#if tb.key === 'desktop'}<span class="rec">{t('Recommended')}</span>{/if}
      </button>
    {/each}
  </div>

  {#if info.tokens_url && (tab === 'terraform' || tab === 'api')}
    <TokenAction {info} zone={exampleZone} bind:token />
  {/if}

  <section class="panel" role="tabpanel">
    {#if tab === 'claude-code' || tab === 'desktop'}
      {#if !info.mcp.enabled}
        {@const p = parts('The MCP server is disabled on this gate. Administrators enable it with {key}.')}
        <p class="note off"><Icon name="lock" size={14} /><span>{p[0]}<span class="mono">mcp.enabled</span>{p[1]}</span></p>
      {:else if !info.mcp.allow_writes}
        <p class="note"><Icon name="shield" size={14} /><span>{t('Read-only: assistants can look up zones, records and the journal, not change them.')}</span></p>
      {:else}
        <p class="note"><Icon name="shield" size={14} /><span>{t('Assistants can change records, always through a plan then an apply, and only records your teams own.')}</span></p>
      {/if}
    {/if}

    {#if tab === 'claude-code' && info.mcp.enabled}
      {@const lists = parts('In Claude Code, {mcp} lists {server} as connected.')}
      <p class="lead">{t('One command. Claude Code runs the helper on every connection and again on a 401 or 403, so the token never goes stale.')}</p>
      <ol class="steps">
        {#if entra}
          {@const p = parts('Install the {azure} and {jq}.')}
          <li>{p[0]}<a href="https://learn.microsoft.com/cli/azure/install-azure-cli" target="_blank" rel="noreferrer">Azure CLI</a>{p[1]}<a href="https://jqlang.org/download/" target="_blank" rel="noreferrer">jq</a>{p[2]}</li>
          <li>{t("Sign in to the gate's tenant:")} <CopyText text={loginCommand(info)} label={t('login command')} /></li>
        {:else}
          {@const p = parts('Install {jq} and a command that prints an access token of {issuer} on stdout.')}
          <li>{p[0]}<a href="https://jqlang.org/download/" target="_blank" rel="noreferrer">jq</a>{p[1]}<span class="mono">{info.issuer?.url ?? t('the gate issuer')}</span>{p[2]}</li>
        {/if}
        <li>
          {#if entra}{t('Add the server:')}{:else}{@const p = parts('Add the server, replacing {command}:')}{p[0]}<span class="mono">{t(TOKEN_COMMAND_PLACEHOLDER)}</span>{p[1]}{/if}
          <HclBlock hcl={claudeCodeCommand(info)} filename="shell" download={false} wrap />
        </li>
        <li>{lists[0]}<span class="mono">/mcp</span>{lists[1]}<span class="mono">dns-gate</span>{lists[2]}</li>
      </ol>
      {#if entra}
        {@const p = parts('If {az} answers that consent is required (AADSTS65001), the gate application does not trust the Azure CLI yet: ask the gate administrators to pre-authorize it.')}
        <p class="hint">{p[0]}<span class="mono">az</span>{p[1]}</p>
      {/if}
    {:else if tab === 'desktop' && info.mcp.enabled}
      {#if info.claude_desktop_extension_url}
        {@const dbl = parts('Double-click the downloaded file, or drag it into Claude Desktop under {settings}, {extensions}. Then click {install}.')}
        {@const conv = parts("Start a {new}: a conversation opened before the sign-in does not pick up the gate's tools.")}
        <p class="lead"><strong>{t('Recommended for most people.')}</strong> {t('Add the gate to Claude Desktop as an extension: no terminal, nothing else to install, you sign in with your usual account.')}</p>
        <p><a class="btn primary" href={CLAUDE_DESKTOP_EXTENSION_PATH} download><Icon name="download" size={14} />{t('Download the Claude Desktop extension')}</a></p>
        <ol class="steps">
          <li>{t('Download the extension with the button above.')}</li>
          <li>{dbl[0]}<strong>{t('Settings')}</strong>{dbl[1]}<strong>{t('Extensions')}</strong>{dbl[2]}<strong>{t('Install')}</strong>{dbl[3]}</li>
          <li>{t("Your browser then opens: sign in once. The gate's tools appear in Claude as soon as you are signed in, and Claude stays signed in after that.")}</li>
          <li>{conv[0]}<strong>{t('new conversation')}</strong>{conv[1]}</li>
        </ol>
        <p class="hint">{t('If Claude Desktop refuses to install it, your organization may only allow approved extensions: ask your Claude administrators.')}</p>
      {/if}
      {@const adv = parts('Advanced: {bridge} and other MCP clients')}
      {@const bridge = parts('Claude Desktop and most other MCP clients only start local servers: {bridge} (Node.js, run with npx) bridges them to the gate.')}
      {@const paste = parts('Add the server to {file} (Settings, Developer, Edit config) and paste the token after {bearer}:')}
      {@const refresh = parts('The token lasts about an hour. To refresh it, run the token command again, replace {header} and restart the client; the extension and Claude Code refresh it on their own. Clients that speak Streamable HTTP and accept custom headers can use the endpoint directly with an {auth} header.')}
      <details class="advanced" open={!info.claude_desktop_extension_url}>
        <summary>{adv[0]}<span class="mono">mcp-remote</span>{adv[1]}</summary>
        <p class="lead">{bridge[0]}<span class="mono">mcp-remote</span>{bridge[1]}</p>
        <ol class="steps">
          <li>{t('Get a token:')} <CopyText text={tokenCommand(info)} label={t('token command')} /></li>
          <li>
            {paste[0]}<span class="mono">claude_desktop_config.json</span>{paste[1]}<span class="mono">Bearer </span>{paste[2]}
            <HclBlock hcl={desktopConfig(info)} filename="claude_desktop_config.json" download={false} />
          </li>
          <li>{t('Restart the client.')}</li>
        </ol>
        <p class="hint">{refresh[0]}<span class="mono">AUTH_HEADER</span>{refresh[1]}<span class="mono">Authorization: Bearer</span>{refresh[2]}</p>
      </details>
    {:else if tab === 'terraform'}
      {@const lead = parts('The {provider} provider talks to the gate, whatever the DNS provider behind a zone: the gate holds the provider credentials, Terraform only proves who runs it.')}
      <p class="lead">{lead[0]}<span class="mono">KamorionLabs/dnsgate</span>{lead[1]}</p>
      <HclBlock hcl={terraformProvider(info, exampleZone)} filename="main.tf" />
      <p class="hint">
        {#if info.tokens_url}{@const p = parts('Terraform reads its token from {env}: get one with {button} above (valid up to one hour).')}{p[0]}<span class="mono">{TOKEN_ENV}</span>{p[1]}<strong>{t('Get an API token')}</strong>{p[2]}
        {:else if entra}{@const p = parts("Terraform signs in with a token of the gate's issuer (locally, your {login}: {command}); the provider documentation lists the supported sign-in methods.")}{p[0]}<span class="mono">az login</span>{p[1]}<span class="mono">{tokenCommand(info)}</span>{p[2]}
        {:else}{t("Terraform signs in with a token of the gate's issuer; the provider documentation lists the supported sign-in methods.")}{/if}
        {t('To move records the gate already holds into a stack, open a zone and use Export Terraform.')}
      </p>
    {:else if tab === 'apps'}
      <ConnectedApps />
    {:else if tab === 'api'}
      {@const lead = parts('The REST API under {path} is the same for every DNS provider and accepts bearer tokens. A change is planned first, then that exact plan is applied:')}
      {@const also = parts('Also {put} and {delete} for one record set, and {audit} for the journal.')}
      <p class="lead">{lead[0]}<span class="mono">/api/v1</span>{lead[1]}</p>
      <HclBlock hcl={curlCommand(info, exampleZone)} filename="shell" download={false} />
      <p class="hint">
        {also[0]}<span class="mono">PUT</span>{also[1]}<span class="mono">DELETE /api/v1/zones/&lbrace;zone&rbrace;/rrsets/&lbrace;host&rbrace;/&lbrace;type&rbrace;</span>{also[2]}<span class="mono">/api/v1/audit</span>{also[3]}
        {t('A plan is valid for a few minutes, for the identity that made it, and only while the zone is unchanged.')}
      </p>
    {/if}
  </section>

  <details class="tech">
    <summary>{t('Technical details')}</summary>
    <dl class="facts">
      <div><dt>{t('Gate URL')}</dt><dd><CopyText text={info.base_url} label={t('gate URL')} /></dd></div>
      <div>
        <dt>{t('MCP endpoint')}</dt>
        <dd>
          {#if info.mcp.enabled}<CopyText text={info.mcp.url} label={t('MCP endpoint')} />{/if}
          <span class="state" class:off={!info.mcp.enabled} class:ro={info.mcp.enabled && !info.mcp.allow_writes}>{mcpState}</span>
        </dd>
      </div>
      {#if info.issuer}
        <div>
          <dt>{t('Sign-in')}</dt>
          <dd>
            {#if entra && info.issuer.tenant_id}{t('Entra ID tenant')} <CopyText text={info.issuer.tenant_id} label={t('tenant id')} />
            {:else}<CopyText text={info.issuer.url} label={t('issuer URL')} />{/if}
          </dd>
        </div>
        {#if entra && info.issuer.tenant_id}
          <div><dt>{t('Issuer')}</dt><dd><CopyText text={info.issuer.url} label={t('issuer URL')} /></dd></div>
        {/if}
      {/if}
      {#if info.client_id}
        <div><dt>{t('Application (client) id')}</dt><dd><CopyText text={info.client_id} label={t('client id')} /></dd></div>
      {/if}
      {#if info.cli_scope}
        <div><dt>{t('Token scope')}</dt><dd><CopyText text={info.cli_scope} label={t('token scope')} /></dd></div>
      {/if}
      {#if info.claude_desktop_extension_url}
        <div><dt>{t('Extension download')}</dt><dd><CopyText text={info.claude_desktop_extension_url} label={t('extension URL')} /></dd></div>
      {/if}
    </dl>
  </details>
{/if}

<style>
  .head {
    display: grid;
    gap: var(--s2);
    margin-bottom: var(--s6);
  }
  h1 {
    font-size: var(--t-h2);
    letter-spacing: -0.015em;
  }
  .meta {
    color: var(--ink-3);
    max-width: 72ch;
  }
  .block {
    height: 160px;
  }
  .tech {
    max-width: 880px;
    margin-top: var(--s8);
    padding-top: var(--s4);
    border-top: 1px solid var(--rule-soft);
  }
  .tech summary {
    width: max-content;
    cursor: pointer;
    color: var(--ink-2);
    font-weight: 500;
    border-radius: var(--r-sm);
  }
  .tech[open] summary {
    margin-bottom: var(--s4);
  }
  .facts {
    margin: 0;
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--s2) var(--s5);
    align-items: center;
  }
  .facts div {
    display: contents;
  }
  .facts dt {
    color: var(--ink-3);
    font-size: 13px;
  }
  .lead strong {
    color: var(--ink);
    font-weight: 600;
  }
  .facts dd {
    margin: 0;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s2);
    color: var(--ink-2);
  }
  .state {
    font-size: 12px;
    padding: 1px 8px;
    border-radius: 6px;
    background: var(--stamp-wash);
    color: var(--stamp);
    font-weight: 500;
  }
  .state.ro {
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
  }
  .state.off {
    background: var(--pencil-wash);
    color: var(--ink-3);
  }
  .tabs {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 2px;
    padding: 3px;
    margin-bottom: var(--s5);
    border-radius: var(--r-lg);
    background: var(--well);
    border: 1px solid var(--rule-soft);
  }
  .tabs button {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 12px;
    border: 0;
    border-radius: 7px;
    background: transparent;
    color: var(--ink-3);
    cursor: pointer;
    font-weight: 500;
  }
  .tabs button[aria-selected='true'] {
    background: var(--sheet-raised);
    color: var(--ink);
    box-shadow: 0 0 0 1px var(--rule);
  }
  .rec {
    font-size: var(--t-caption);
    padding: 0 6px;
    border-radius: 8px;
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
  }
  .panel {
    display: grid;
    gap: var(--s4);
    max-width: 880px;
  }
  .note {
    display: flex;
    align-items: center;
    gap: var(--s2);
    padding: var(--s2) var(--s3);
    border-radius: var(--r-md);
    background: var(--seal-ink-wash);
    color: var(--seal-ink);
    font-weight: 500;
  }
  .note.off {
    background: var(--pencil-wash);
    color: var(--ink-2);
  }
  .lead {
    color: var(--ink-2);
    font-size: var(--t-lead);
  }
  .steps {
    margin: 0;
    padding-left: var(--s5);
    display: grid;
    gap: var(--s3);
    color: var(--ink-2);
  }
  .steps li {
    padding-left: var(--s1);
  }
  .steps :global(.hcl) {
    margin-top: var(--s2);
  }
  .panel :global(.hcl pre) {
    max-height: none;
  }
  .facts :global(.copy),
  .steps :global(.copy) {
    text-align: left;
  }
  @media (max-width: 560px) {
    .facts {
      grid-template-columns: minmax(0, 1fr);
      gap: 2px;
    }
    .facts dd {
      margin-bottom: var(--s2);
    }
  }
  @media (max-width: 720px) {
    .facts :global(.copy),
    .steps :global(.copy) {
      max-width: 100%;
      word-break: break-all;
    }
  }
  .hint {
    color: var(--ink-3);
  }
  .btn.primary {
    height: 38px;
    padding: 0 var(--s4);
    background: var(--seal-ink);
    color: var(--sheet);
    border-color: transparent;
    text-decoration: none;
  }
  .advanced {
    display: grid;
    gap: var(--s4);
    padding-top: var(--s4);
    border-top: 1px solid var(--rule-soft);
  }
  .advanced summary {
    cursor: pointer;
    color: var(--ink-2);
    font-weight: 500;
  }
  .advanced[open] summary {
    margin-bottom: var(--s4);
  }
  a {
    color: var(--seal-ink);
  }
</style>
