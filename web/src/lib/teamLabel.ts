import type { TeamInfo } from './types';

/**
 * Display name of a team: the start of its description up to ":" when short
 * ("Kamorion: web site..." gives "Kamorion"), else its name with a capital.
 */
export function teamLabel(team: Pick<TeamInfo, 'name' | 'description'>): string {
  const head = team.description?.split(':')[0]?.trim();
  if (head && team.description!.includes(':') && head.length <= 32) return head;
  return team.name.charAt(0).toUpperCase() + team.name.slice(1);
}
