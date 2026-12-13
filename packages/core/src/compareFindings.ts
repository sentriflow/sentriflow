import type { RuleResult } from './types/IRule';

/** A masked scan result with a stable, caller-supplied configuration identity. */
export interface ScopedFinding extends Pick<RuleResult, 'passed' | 'ruleId' | 'message' | 'level' | 'absent'> {
  /** Stable identity of the logical device or configuration being compared. */
  scope: string;
  /** Stable identity of the object within the scope, independent of line numbers. */
  objectIdentity: string;
}

export interface FindingsDelta {
  /** Indices into the candidate, in candidate order. */
  introduced: number[];
  /** Indices into the baseline, in baseline order. */
  resolved: number[];
  /** Matched indices in candidate order. */
  unchanged: Array<{ baseline: number; candidate: number }>;
}

function identity(finding: ScopedFinding): string {
  return JSON.stringify([
    finding.scope,
    finding.objectIdentity,
    finding.ruleId,
    finding.level,
    finding.absent === true,
    finding.message.trim().replace(/\s+/g, ' '),
  ]);
}

/**
 * Compare failures from two complete scans run with the same rules and policy.
 * The caller establishes scan completeness and semantic object identity.
 * Matching ignores line locations and retains the multiplicity of identical
 * findings. A different message or severity resolves the old finding and
 * introduces the new one. The output contains positions into the supplied
 * lists, so it carries no configuration text, messages or identities.
 */
export function compareFindings(
  baseline: readonly ScopedFinding[],
  candidate: readonly ScopedFinding[],
): FindingsDelta {
  const buckets = new Map<string, { indices: number[]; next: number }>();
  baseline.forEach((finding, index) => {
    if (finding.passed) return;
    const key = identity(finding);
    const bucket = buckets.get(key);
    if (bucket) bucket.indices.push(index);
    else buckets.set(key, { indices: [index], next: 0 });
  });

  const introduced: number[] = [];
  const unchanged: FindingsDelta['unchanged'] = [];
  const matchedBaseline = new Set<number>();
  candidate.forEach((finding, index) => {
    if (finding.passed) return;
    const bucket = buckets.get(identity(finding));
    const match = bucket?.indices[bucket.next];
    if (bucket && match !== undefined) {
      bucket.next++;
      matchedBaseline.add(match);
      unchanged.push({ baseline: match, candidate: index });
    } else {
      introduced.push(index);
    }
  });

  const resolved: number[] = [];
  baseline.forEach((finding, index) => {
    if (!finding.passed && !matchedBaseline.has(index)) resolved.push(index);
  });
  return { introduced, resolved, unchanged };
}
