import type { PolicyImpact } from '../../core/src/consistency/impact';

/** Keep excluded captures out of the unchecked bucket, including unrelated extra files. */
export interface HierarchyCoverage {
  members: number;
  targeted: number;
  unchecked: number;
  unavailable: number;
  matched: number;
  mismatched: number;
  unassessed: number;
}

export function hierarchyCoverage(members: number, impact: PolicyImpact): HierarchyCoverage {
  const { devices, untargeted, matched, mismatched, unassessed } = impact;
  return {
    members, targeted: devices, unchecked: untargeted, matched, mismatched, unassessed,
    unavailable: members - devices - untargeted,
  };
}

export function hierarchyCoverageText({ members, targeted, unchecked, unavailable }: HierarchyCoverage): string {
  return [
    `${targeted} of ${members} policy ${members === 1 ? 'member' : 'members'} targeted`,
    `${unchecked} unchecked (no requirements)`,
    ...(unavailable ? [`${unavailable} without eligible captures`] : []),
  ].join(' · ');
}

/** Summary totals assign each device to one bucket, while technical findings can overlap. */
export function hierarchyCoverageNote(coverage: HierarchyCoverage): string {
  const totals = hierarchyCoverageText(coverage);
  return coverage.unassessed
    ? totals + '. A device with both a mismatch and an unassessed check counts as unassessed in fleet totals.'
    : totals + '.';
}

/** A successful membership check alone says nothing about configuration compliance. */
export function hierarchyPassLabel(coverage: HierarchyCoverage): string {
  if (!coverage.targeted) return 'No requirements';
  return coverage.unchecked ? 'Targeted checks match' : 'Matches';
}
