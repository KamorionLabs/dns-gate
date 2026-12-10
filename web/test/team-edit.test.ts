// Team creation and looks as a managed policy document.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTeam } from '../src/lib/teamDoc.ts';

const managed = { groups: {}, roles: {}, bindings: [], virtual_keys: [], teams: { web: { members: {} } }, team_looks: { web: { label: 'Web' } } };

test('a new team is declared with its groups and description, its look apart', () => {
  const d = withTeam(managed, { name: 'ops', isNew: true, look: { label: ' Ops ', description: 'Operations', logo: '' }, groups: ['devops'] });
  assert.deepEqual(d.teams?.ops, { description: 'Operations', members: { groups: ['devops'] } });
  assert.deepEqual(d.team_looks?.ops, { label: 'Ops' });
  assert.deepEqual(d.team_looks?.web, { label: 'Web' });
});

test('an existing team only changes its look; an empty look is removed', () => {
  const d = withTeam(managed, { name: 'kamorion', isNew: false, look: { label: 'Kamorion', description: 'Infra', logo: 'data:image/png;base64,AA==' }, groups: [] });
  assert.equal(d.teams?.kamorion, undefined);
  assert.deepEqual(d.team_looks?.kamorion, { label: 'Kamorion', description: 'Infra', logo: 'data:image/png;base64,AA==' });
  const e = withTeam(managed, { name: 'web', isNew: false, look: { label: '  ' }, groups: [] });
  assert.equal(e.team_looks?.web, undefined);
});

test('without a managed layer the document starts empty', () => {
  const d = withTeam(undefined, { name: 'kamorion', isNew: false, look: { label: 'K' }, groups: [] });
  assert.deepEqual(d.bindings, []);
  assert.deepEqual(d.team_looks, { kamorion: { label: 'K' } });
});
