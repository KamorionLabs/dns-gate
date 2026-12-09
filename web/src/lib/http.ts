// JSON client of /api/v1, independent of the browser globals so it can be
// tested with a mock fetch.
import type { ForwardList, IssuedToken, OAuthGrant, OAuthGrantList, PlanResult, RRsetChange, TeamDetail, TeamList, Transfer, TransferPage, TransferProposal, TransferQuery, ValidationError } from './types';
import { t } from './i18n';

export class ApiError extends Error {
  readonly status: number;
  readonly reason: string;
  readonly errors: ValidationError[];
  readonly details?: unknown;
  /** The whole JSON error body, for the fields some endpoints add (the transfer of a failed approval). */
  readonly body?: Record<string, unknown>;
  constructor(status: number, reason: string, message: string, errors: ValidationError[] = [], details?: unknown, body?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.reason = reason;
    this.errors = errors;
    this.details = details;
    this.body = body;
  }
}

export type Method = 'GET' | 'POST' | 'PUT' | 'DELETE';

export interface HttpDeps {
  fetch: typeof fetch;
  /** Value of the gate_csrf cookie. */
  csrf: () => string;
  /** 401: sign in again. */
  onUnauthenticated: () => void;
  /** 403 reauth_required: step-up sign-in. */
  onReauth: () => void;
}

export type Request = <T>(method: Method, path: string, body?: unknown, text?: boolean) => Promise<T>;

export function createRequest(deps: HttpDeps): Request {
  return async function request<T>(method: Method, path: string, body?: unknown, text = false): Promise<T> {
    const headers: Record<string, string> = { Accept: text ? 'text/plain' : 'application/json' };
    if (method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      headers['X-Gate-CSRF'] = deps.csrf();
    }
    const res = await deps.fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (res.status === 401) {
      deps.onUnauthenticated();
      throw new ApiError(401, 'unauthenticated', t('Redirecting to sign-in'));
    }
    if (!res.ok) {
      let reason = 'error';
      let message = res.statusText || `HTTP ${res.status}`;
      let errors: ValidationError[] = [];
      let details: unknown;
      let body: Record<string, unknown> | undefined;
      try {
        const b = (await res.json()) as { reason?: string; message?: string; errors?: ValidationError[]; details?: unknown };
        reason = b.reason ?? reason;
        message = b.message ?? message;
        errors = b.errors ?? [];
        details = b.details;
        body = b as Record<string, unknown>;
      } catch {
        // non-JSON error body
      }
      if (res.status === 403 && reason === 'reauth_required') deps.onReauth();
      throw new ApiError(res.status, reason, message, errors, details, body);
    }
    return (text ? await res.text() : await res.json()) as T;
  };
}

/** A gate token for the signed-in browser session (403 session_required for a bearer caller). */
export const issueToken = (request: Request) => request<IssuedToken>('POST', '/api/v1/tokens', {});

const zonePath = (zone: string) => '/api/v1/zones/' + encodeURIComponent(zone);

/**
 * DNS writes: a plan (dry run, returns the diff and a plan_id), then the apply of exactly that plan.
 * team, one of the user's teams, is the team the plan is made for; without it, the default team.
 */
export function dnsWrites(request: Request) {
  // the Go side may send a null list
  const norm = (r: PlanResult): PlanResult => ({ ...r, changes: r.changes ?? [] });
  return {
    plan: (zone: string, changes: RRsetChange[], team?: string) =>
      request<PlanResult>('POST', zonePath(zone) + '/plan', team ? { changes, team } : { changes }).then(norm),
    apply: (zone: string, planId: string, team?: string) =>
      request<PlanResult>('POST', zonePath(zone) + '/apply', team ? { plan_id: planId, team } : { plan_id: planId }).then(norm),
  };
}

/** URL forwards of a zone with the HTTPS status of its forwards (the Go side may send null lists). */
export function forwardsApi(request: Request) {
  return {
    forwards: (zone: string) =>
      request<ForwardList>('GET', zonePath(zone) + '/forwards').then((l) => ({
        ...l,
        forwards: (l.forwards ?? []).map((r) => ({ ...r, values: r.values ?? [] })),
      })),
  };
}

function query(q: object): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v !== undefined && v !== '' && v !== null) p.set(k, String(v));
  }
  const s = p.toString();
  return s ? '?' + s : '';
}

// the Go side may send null lists
const normT = (t: Transfer): Transfer => ({ ...t, rrsets: t.rrsets ?? [] });

/**
 * The transfer an approval refusal carries: failed (412, its record sets
 * changed) or still applying (423 zone locked, 502 provider or store
 * unavailable, retried by the gate).
 */
export function transferOf(e: unknown): Transfer | undefined {
  const t = e instanceof ApiError ? e.body?.transfer : undefined;
  return t && typeof t === 'object' ? normT(t as Transfer) : undefined;
}

/** Teams and ownership transfers. */
export function teamsApi(request: Request) {
  const tr = '/api/v1/transfers/';
  return {
    teams: () => request<TeamList>('GET', '/api/v1/teams').then((l) => ({ ...l, teams: (l.teams ?? []).map((t) => ({ ...t, roles: t.roles ?? [] })) })),
    team: (name: string) =>
      request<TeamDetail>('GET', '/api/v1/teams/' + encodeURIComponent(name)).then((d) => ({
        ...d,
        roles: d.roles ?? [],
        owned: d.owned ?? [],
        transfers: (d.transfers ?? []).map(normT),
      })),
    transfers: (q: TransferQuery) =>
      request<TransferPage>('GET', '/api/v1/transfers' + query(q)).then((p) => ({ ...p, transfers: (p.transfers ?? []).map(normT) })),
    transfer: (id: string) => request<Transfer>('GET', tr + encodeURIComponent(id)).then(normT),
    proposeTransfer: (zone: string, req: TransferProposal) => request<Transfer>('POST', zonePath(zone) + '/transfers', req).then(normT),
    decideTransfer: (id: string, approve: boolean, comment: string) =>
      request<Transfer>('POST', tr + encodeURIComponent(id) + (approve ? '/approve' : '/reject'), { comment }).then(normT),
    renameTeam: (team: string, to: string, comment: string, apply = false) =>
      request<Transfer>('POST', '/api/v1/teams/' + encodeURIComponent(team) + '/rename', apply ? { to, comment, apply } : { to, comment }).then(normT),
  };
}

/** Filter of the grants of a client or a user (gate.oauth.manage). */
export interface GrantFilter {
  client?: string;
  subject?: string;
}

/** Connected applications: the OAuth grants of the user, or of a client or user for gate.oauth.manage. */
export function oauthGrantsApi(request: Request) {
  const base = '/api/v1/oauth/grants';
  return {
    list: (f: GrantFilter = {}) =>
      request<OAuthGrantList>('GET', base + query(f)).then((l) => ({ ...l, grants: (l.grants ?? []).map((g) => ({ ...g, scopes: g.scopes ?? [] })) })),
    revoke: (id: string) => request<string>('DELETE', base + '/' + encodeURIComponent(id), undefined, true),
    revokeAll: (f: GrantFilter) => request<{ revoked: number }>('DELETE', base + query(f)),
  };
}

const scopeLabels: Record<string, string> = {
  'dns.read': 'Read zones, records, teams and the journal',
  'dns.plan': 'Prepare changes',
  'dns.write': 'Change records and forwards',
  'dns.adopt': 'Adopt records',
  'dns.transfer': 'Ownership transfers',
  'policy.read': 'Read the policy',
};

/** Readable label of a scope. */
export const scopeLabel = (s: string) => (scopeLabels[s] ? t(scopeLabels[s]) : s);

/** Active grants first, then the most recently used. */
export function sortGrants(gs: OAuthGrant[]): OAuthGrant[] {
  const rank = (g: OAuthGrant) => (g.status === 'active' ? 0 : 1);
  return [...gs].sort((a, b) => rank(a) - rank(b) || b.last_used_at.localeCompare(a.last_used_at));
}
