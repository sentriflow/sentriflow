export interface DetectionInput {
  readonly sample: string;
  readonly lines: readonly string[];
  readonly footer: string;
}

export type DetectionRegion = 'sample' | 'footer' | 'source';

/** Half-open offsets in the specified input region. Emit only for a positive match. */
export type DetectionWitnessSink = (id: string, region: DetectionRegion, start: number, end: number) => void;
type ConstituentId = string | ((match: RegExpExecArray) => string);

export interface DetectionMarker {
  readonly id: string;
  readonly vendorId: string;
  readonly weight: number;
  matches(input: DetectionInput, witness?: DetectionWitnessSink): boolean;
}

/** Higher weights preserve the original first-match order of the 166 decisions. */
export function compatibilityWeight(rank: number): number {
  return 167 - rank;
}

export function reportPatternMatch(
  match: RegExpExecArray,
  id: ConstituentId,
  witness: DetectionWitnessSink,
  region: DetectionRegion,
  offset = 0,
): void {
  const text = match[0];
  const start = match.index + text.length - text.trimStart().length;
  const end = match.index + text.trimEnd().length;
  if (start < end) witness(typeof id === 'string' ? id : id(match), region, offset + start, offset + end);
}

/** Detection patterns are non-stateful. Use the same expression on both paths. */
export function matchesPattern(
  text: string,
  pattern: RegExp,
  id: ConstituentId,
  witness?: DetectionWitnessSink,
  region: DetectionRegion = 'sample',
): boolean {
  if (!witness) return pattern.test(text);
  const match = pattern.exec(text);
  if (!match) return false;
  reportPatternMatch(match, id, witness, region);
  return true;
}

/** Report a participating line after its complete compound predicate succeeds. */
export function reportSampleLine(
  lines: readonly string[],
  line: number,
  id: string,
  witness: DetectionWitnessSink,
): void {
  let start = 0;
  for (let n = 0; n < line; n++) start += (lines[n]?.length ?? 0) + 1;
  const text = lines[line];
  if (!text?.trim()) return;
  witness(id, 'sample', start + text.length - text.trimStart().length, start + text.trimEnd().length);
}

export type DetectionPattern = readonly [constituentId: ConstituentId, pattern: RegExp];

/** Ordered alternatives in one compatibility row. */
export function matchesAny(
  text: string,
  patterns: readonly DetectionPattern[],
  witness?: DetectionWitnessSink,
  region: DetectionRegion = 'sample',
): boolean {
  for (const [id, pattern] of patterns) {
    if (matchesPattern(text, pattern, id, witness, region)) return true;
  }
  return false;
}

export function sampleMarker(
  id: string,
  vendorId: string,
  rank: number,
  ...patterns: DetectionPattern[]
): DetectionMarker {
  return {
    id,
    vendorId,
    weight: compatibilityWeight(rank),
    matches: (input, witness) => matchesAny(input.sample, patterns, witness),
  };
}
