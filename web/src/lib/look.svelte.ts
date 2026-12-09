import { applyBrand, initialBrand, type Brand } from './theme';

/** Look of the instance, reactive: views pick their Kamorion layout from it. */
export const look = $state<{ brand: Brand }>({ brand: initialBrand() });

export function setBrand(b: Brand) {
  look.brand = b;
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
