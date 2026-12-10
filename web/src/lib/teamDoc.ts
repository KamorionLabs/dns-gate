// A team declaration and look in the managed policy document; pure, for tests.
import type { PolicyDocument, TeamLook } from './types';

export interface TeamEdit {
  /** Team name: a new one is declared, an existing one keeps its declaration. */
  name: string;
  isNew: boolean;
  look: TeamLook;
  /** Members of a new team: policy groups. */
  groups: string[];
}

const EMPTY: PolicyDocument = { groups: {}, roles: {}, bindings: [], virtual_keys: [] };
export const TEAM_NAME = /^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$/;

/** The managed document with the team declared (new) and its look set; empty look fields are dropped. */
export function withTeam(managed: PolicyDocument | undefined, e: TeamEdit): PolicyDocument {
  const doc = managed ?? EMPTY;
  const look: TeamLook = {};
  const label = e.look.label?.trim();
  const description = e.look.description?.trim();
  if (label) look.label = label;
  if (e.look.logo) look.logo = e.look.logo;
  // A new team carries its description in its declaration.
  if (description && !e.isNew) look.description = description;
  const looks = { ...(doc.team_looks ?? {}) };
  if (Object.keys(look).length) looks[e.name] = look;
  else delete looks[e.name];
  const teams = { ...(doc.teams ?? {}) };
  if (e.isNew) teams[e.name] = { ...(description ? { description } : {}), members: e.groups.length ? { groups: e.groups } : {} };
  // Explicit teams and looks: the server keeps the active ones only when they are omitted.
  return { ...doc, teams, team_looks: looks };
}
