export type Theme = 'light' | 'dark';
const KEY = 'dns-gate.theme';

function stored(): Theme | null {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : null;
  } catch {
    return null;
  }
}

export function systemTheme(): Theme {
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function initialTheme(): Theme {
  return stored() ?? systemTheme();
}

export function applyTheme(t: Theme, persist = false) {
  document.documentElement.dataset.theme = t;
  if (!persist) return;
  try {
    localStorage.setItem(KEY, t);
  } catch {
    // storage unavailable (private mode): theme still applies for this page
  }
}

export type Brand = 'ledger' | 'kamorion';
const BRAND_KEY = 'dns-gate.brand';

/** Look of the instance (ui.theme); remembered so the next load starts in it. */
export function initialBrand(): Brand {
  try {
    return localStorage.getItem(BRAND_KEY) === 'kamorion' ? 'kamorion' : 'ledger';
  } catch {
    return 'ledger';
  }
}

export function applyBrand(b: Brand) {
  document.documentElement.dataset.brand = b;
  try {
    localStorage.setItem(BRAND_KEY, b);
  } catch {
    // storage unavailable: the look still applies to this page
  }
}
