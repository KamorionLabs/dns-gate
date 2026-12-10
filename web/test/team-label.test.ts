// Display names of teams in the Kamorion layout.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { teamBlurb, teamLabel } from '../src/lib/teamLabel.ts';

test('team label comes from a short description prefix, else the name', () => {
  assert.equal(teamLabel({ name: 'kamorion', description: 'Kamorion: web site and infrastructure records' }), 'Kamorion');
  assert.equal(teamLabel({ name: 'homebox-dsi', description: 'Records outside the web site' }), 'Homebox-dsi');
  assert.equal(teamLabel({ name: 'homebox-dsi', label: 'Homebox IT', description: 'Homebox IT (DSI): records' }), 'Homebox IT');
  assert.equal(teamLabel({ name: 'web' }), 'Web');
  assert.equal(teamLabel({ name: 'x', description: 'A very long prefix that goes on and on and on: rest' }), 'X');
});

test('the blurb drops the name prefix the title already shows', () => {
  assert.equal(teamBlurb({ name: 'kamorion', description: 'Kamorion: web site records' }), 'web site records');
  assert.equal(teamBlurb({ name: 'web', description: 'Records outside the web site' }), 'Records outside the web site');
  assert.equal(teamBlurb({ name: 'web', description: 'Web:' }), undefined);
  assert.equal(teamBlurb({ name: 'web' }), undefined);
});
