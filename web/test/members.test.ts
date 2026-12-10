// Team members in plain words.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { iamRoleName, memberChips, shortRole } from '../src/lib/members.ts';

test('IAM role ARNs read as their short role name', () => {
  assert.equal(iamRoleName('arn:aws:iam::123456789012:role/homebox-terraform-dns-apply-codebuild-role'), 'homebox-terraform-dns-apply-codebuild-role');
  assert.equal(iamRoleName('arn:aws:iam::123456789012:role/service/ci-role'), 'ci-role');
  assert.equal(iamRoleName('arn:aws:sts::123456789012:assumed-role/deployer/session'), 'deployer');
  assert.equal(iamRoleName('repo:acme/site:ref:refs/heads/main'), undefined);
  assert.equal(shortRole('homebox-terraform-dns-apply-codebuild-role'), 'homebox-terraform-dns-apply');
  assert.equal(shortRole('role'), 'role');
});

test('groups, then one chip per IAM role, else the matcher described', () => {
  const arn = 'arn:aws:iam::1:role/dns-plan-codebuild-role';
  const chips = memberChips(
    { groups: ['devops'], subjects: [{ issuer: 'aws', claims: { sub: [arn] } }, { issuer: 'gh', claims: { sub: ['repo:a/b:ref:main'] } }] },
    (s) => `described ${s.issuer}`,
    (g) => (g === 'devops' ? 'DevOps team' : undefined),
  );
  assert.deepEqual(chips, [
    { label: 'devops', kind: 'group', title: 'DevOps team' },
    { label: 'dns-plan', kind: 'pipeline', title: arn },
    { label: 'described gh', kind: 'identity', title: 'described gh' },
  ]);
});
