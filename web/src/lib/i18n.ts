// Console language. English is the source text: t() returns it unless the
// instance locale (ui.locale, sent in /api/v1/me) has a translation for it.
import { FR } from './i18n/fr/index';

export type Locale = 'en' | 'fr';
const KEY = 'dns-gate.locale';
const DICTS: Record<Locale, Record<string, string>> = { en: {}, fr: FR };

function stored(): Locale {
  try {
    return localStorage.getItem(KEY) === 'fr' ? 'fr' : 'en';
  } catch {
    return 'en';
  }
}

// Remembered so the next page load starts in the right language before /me answers.
let current: Locale = typeof localStorage === 'undefined' ? 'en' : stored();

export const locale = (): Locale => current;

export function setLocale(l: Locale) {
  current = l === 'fr' ? 'fr' : 'en';
  if (typeof document !== 'undefined') document.documentElement.lang = current;
  try {
    localStorage.setItem(KEY, current);
  } catch {
    // storage unavailable: the language still applies to this page
  }
}

/** Translates an English text; {name} placeholders take vars[name]. */
export function t(en: string, vars?: Record<string, string | number>): string {
  const s = DICTS[current][en] ?? en;
  return vars ? s.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m)) : s;
}

/** Number with the locale's separators (1 234 in French, 1,234 in English). */
export const num = (n: number) => n.toLocaleString(current === 'fr' ? 'fr-FR' : 'en-US');
