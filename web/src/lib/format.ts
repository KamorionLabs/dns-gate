import { humanSeconds } from './duration';
import { locale, t, type Locale } from './i18n';

const units: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 365 * 86400],
  ['month', 30 * 86400],
  ['week', 7 * 86400],
  ['day', 86400],
  ['hour', 3600],
  ['minute', 60],
];
// Formatters per locale, built on first use so the locale known after load applies.
const formatters = new Map<Locale, ReturnType<typeof build>>();
function build(l: Locale) {
  const tag = l === 'fr' ? 'fr-FR' : 'en-GB';
  return {
    rtf: new Intl.RelativeTimeFormat(l, { numeric: 'auto', style: 'short' }),
    abs: new Intl.DateTimeFormat(tag, {
      year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short',
    }),
    day: new Intl.DateTimeFormat(tag, { weekday: 'long', day: 'numeric', month: 'long' }),
    hm: new Intl.DateTimeFormat(tag, { hour: '2-digit', minute: '2-digit' }),
  };
}
function fmt() {
  const l = locale();
  let f = formatters.get(l);
  if (!f) formatters.set(l, (f = build(l)));
  return f;
}

export function relative(iso: string | undefined, now: number): string {
  if (!iso) return '—';
  const diff = (new Date(iso).getTime() - now) / 1000;
  const a = Math.abs(diff);
  if (a < 45) return diff < 0 ? t('just now') : t('in a moment');
  for (const [unit, s] of units) {
    if (a >= s) return fmt().rtf.format(Math.round(diff / s), unit);
  }
  return fmt().rtf.format(Math.round(diff / 60), 'minute');
}

export const absolute = (iso: string | undefined) => (iso ? fmt().abs.format(new Date(iso)) : '');
export const dayLabel = (iso: string) => fmt().day.format(new Date(iso));
export const clockTime = (iso: string) => fmt().hm.format(new Date(iso));

/** A TTL in seconds for people: 600 → "10 min", 3600 → "1 h". */
export const ttl = (seconds: number): string => humanSeconds(seconds);

/** Splits a relative host into its own label and the zone suffix for display. */
export function fqdn(host: string, zone: string): { name: string; suffix: string } {
  if (host === '@' || host === '') return { name: '@', suffix: zone };
  return { name: host, suffix: '.' + zone };
}

/**
 * Shortens long hash labels (ACM validation names and targets) in the middle,
 * so the meaningful labels stay visible: "_3c1f7975a04266ab0090ec27fdc30be9.api"
 * becomes "_3c1f7975…0be9.api". The full name stays in titles and copies.
 */
export function shortHashes(name: string): string {
  return name
    .split('.')
    .map((l) => (/^_?[0-9a-f]{20,}$/i.test(l) ? l.slice(0, l.startsWith('_') ? 9 : 8) + '…' + l.slice(-4) : l))
    .join('.');
}
