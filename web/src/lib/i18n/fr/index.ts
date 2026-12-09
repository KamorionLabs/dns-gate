// French texts of the console, keyed by their English source. One file per
// area so translations of different views never collide.
import { common } from './common';
import { zone } from './zone';
import { zones } from './zones';
import { journal } from './journal';
import { teams } from './teams';
import { policy } from './policy';
import { connect } from './connect';
import { kshell } from './kshell';
import { kzone } from './kzone';
import { kjournal } from './kjournal';
import { kteams } from './kteams';
import { kpolicy } from './kpolicy';

export const FR_PARTS: Record<string, Record<string, string>> = { common, zone, zones, journal, teams, policy, connect, kshell, kzone, kjournal, kteams, kpolicy };
export const FR: Record<string, string> = Object.assign({}, ...Object.values(FR_PARTS));
