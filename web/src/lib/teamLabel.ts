import type { TeamInfo } from './types';

/**
 * Display name of a team: its label (team_looks), else the start of its description up to ":" when short
 * ("Kamorion: web site..." gives "Kamorion"), else its name with a capital.
 */
export function teamLabel(team: Pick<TeamInfo, 'name' | 'description' | 'label'>): string {
  if (team.label) return team.label;
  const head = team.description?.split(':')[0]?.trim();
  if (head && team.description!.includes(':') && head.length <= 32) return head;
  return team.name.charAt(0).toUpperCase() + team.name.slice(1);
}

/** The description without the "Name:" prefix teamLabel turns into the title. */
export function teamBlurb(team: Pick<TeamInfo, 'name' | 'description'>): string | undefined {
  const d = team.description?.trim();
  const i = d?.indexOf(':') ?? -1;
  return d && i >= 0 && d.slice(0, i).trim() === teamLabel({ name: team.name, description: d }) ? d.slice(i + 1).trim() || undefined : d || undefined;
}
