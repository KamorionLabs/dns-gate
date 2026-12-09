import { applyBrand, initialBrand, type Brand } from './theme';

function remembered(): boolean {
  try {
    return localStorage.getItem('dns-gate.brand') !== null;
  } catch {
    return false;
  }
}

/**
 * Look of the instance, reactive: views pick their Kamorion layout from it.
 * known: the look comes from /me or from a previous visit, not a guess.
 */
export const look = $state<{ brand: Brand; known: boolean }>({ brand: initialBrand(), known: remembered() });

export function setBrand(b: Brand) {
  look.brand = b;
  look.known = true;
  applyBrand(b);
}

export const kamorion = () => look.brand === 'kamorion';

const LAST_ZONE = 'dns-gate.last-zone';

/** Zone opened last: the sidebar's "Records" entry goes back to it. */
export function lastZone(): string | null {
  try {
    return localStorage.getItem(LAST_ZONE);
  } catch {
    return null;
  }
}

export function rememberZone(zone: string) {
  try {
    localStorage.setItem(LAST_ZONE, zone);
  } catch {
    // storage unavailable: the sidebar falls back to the first zone
  }
}
