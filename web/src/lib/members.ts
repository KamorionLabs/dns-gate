// Members of a team in plain words: policy groups by name, AWS IAM roles by
// their short name, anything else as the caller describes it. Pure, for tests.
import type { SubjectMatcher } from './types';

export interface MemberChip {
  label: string;
  kind: 'group' | 'pipeline' | 'identity';
  /** Full value, for the tooltip. */
  title: string;
}

const ROLE_ARN = /^arn:aws[\w-]*:(?:iam::\d+:role\/(?:[^/]+\/)*|sts::\d+:assumed-role\/)([^/]+)/;

/** The name of an IAM role ARN (or assumed-role ARN), undefined for anything else. */
export const iamRoleName = (v: string): string | undefined => ROLE_ARN.exec(v)?.[1];

/** A role name without its trailing "-role" or "-codebuild-role". */
export const shortRole = (n: string): string => n.replace(/(-codebuild)?-role$/, '') || n;

export function memberChips(
  m: { groups?: string[]; subjects?: SubjectMatcher[] },
  describe: (s: SubjectMatcher) => string,
  groupTitle: (g: string) => string | undefined = () => undefined,
): MemberChip[] {
  const out: MemberChip[] = (m.groups ?? []).map((g) => ({ label: g, kind: 'group', title: groupTitle(g) ?? g }));
  for (const s of m.subjects ?? []) {
    const subs = s.claims?.sub ?? [];
    const roles = subs.map(iamRoleName);
    // One chip per IAM role when the matcher is a list of roles; otherwise the matcher as a whole.
    if (subs.length && roles.every(Boolean) && Object.keys(s.claims ?? {}).length === 1) {
      subs.forEach((v, i) => out.push({ label: shortRole(roles[i]!), kind: 'pipeline', title: v }));
    } else {
      const d = describe(s);
      out.push({ label: d, kind: 'identity', title: d });
    }
  }
  return out;
}
