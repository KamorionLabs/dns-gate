import { test } from 'node:test';
import assert from 'node:assert/strict';
import { t, setLocale } from '../src/lib/i18n';
import { FR_PARTS } from '../src/lib/i18n/fr/index';

test('English is the source text, French replaces it with its placeholders', () => {
  setLocale('en');
  assert.equal(t('Teams'), 'Teams');
  assert.equal(t('{n} transfers waiting for your decision', { n: 3 }), '3 transfers waiting for your decision');
  setLocale('fr');
  assert.equal(t('Teams'), 'Équipes');
  assert.equal(t('{n} transfers waiting for your decision', { n: 3 }), '3 transferts attendent votre décision');
  assert.equal(t('A text nobody translated'), 'A text nobody translated');
  setLocale('en');
});

test('French files never give two translations of one English text', () => {
  const seen = new Map<string, string>();
  for (const [part, dict] of Object.entries(FR_PARTS)) {
    for (const [en, fr] of Object.entries(dict)) {
      const prev = seen.get(en);
      if (prev !== undefined) assert.equal(fr, FR_PARTS[prev][en], `"${en}" translated differently in ${prev} and ${part}`);
      else seen.set(en, part);
    }
  }
});

test('every French text keeps the placeholders of its English source', () => {
  for (const dict of Object.values(FR_PARTS)) {
    for (const [en, fr] of Object.entries(dict)) {
      const ph = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join();
      assert.equal(ph(fr), ph(en), `placeholders of "${en}"`);
    }
  }
});
