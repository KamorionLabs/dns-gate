// Creating a team or changing how it shows (name, logo, description): a
// policy proposal on the managed layer, approved and activated as usual.
import { api, ApiError } from './api';
import type { EffectivePolicy, ValidationError } from './types';
import { withTeam, type TeamEdit } from './teamDoc';

export { TEAM_NAME, type TeamEdit } from './teamDoc';
import { t } from './i18n';

export interface TeamEditOutcome {
  id?: string;
  error?: string;
  errors?: ValidationError[];
}

export async function proposeTeam(p: EffectivePolicy, e: TeamEdit): Promise<TeamEditOutcome> {
  try {
    const r = await api.propose({
      parent_id: p.active?.id ?? '',
      // A plain JSON copy: the policy and the picked groups may be reactive proxies.
      document: JSON.parse(JSON.stringify(withTeam(p.managed, e))),
      comment: e.isNew ? `Create team ${e.name}` : `Change how team ${e.name} shows`,
    });
    return { id: r.id };
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.reason === 'reauth_required') return {};
      if (err.reason === 'stale_revision') return { error: t('The policy changed while the proposal was prepared. Try again.') };
      if (err.reason === 'invalid_policy') return { error: err.message, errors: err.errors };
      if (err.status === 403) return { error: t('You are not allowed to propose policy revisions.') };
    }
    return { error: (err as Error).message };
  }
}

/** A picked image as a square PNG data URL of at most `size` pixels, small enough for the policy. */
export async function logoDataURL(file: File, size = 96): Promise<string> {
  const bmp = await createImageBitmap(file);
  const scale = Math.min(1, size / Math.max(bmp.width, bmp.height));
  const w = Math.max(1, Math.round(bmp.width * scale));
  const h = Math.max(1, Math.round(bmp.height * scale));
  const c = document.createElement('canvas');
  c.width = c.height = Math.max(w, h);
  c.getContext('2d')!.drawImage(bmp, (c.width - w) / 2, (c.height - h) / 2, w, h);
  bmp.close();
  return c.toDataURL('image/png');
}
