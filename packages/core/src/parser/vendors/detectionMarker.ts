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
  const { start, end } = patternMatchSpan(match, offset);
  if (start < end) witness(typeof id === 'string' ? id : id(match), region, start, end);
}

function patternMatchSpan(match: RegExpExecArray, offset: number): { start: number; end: number } {
  const text = match[0];
  return {
    start: offset + match.index + text.length - text.trimStart().length,
    end: offset + match.index + text.trimEnd().length,
  };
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

/** Report the actual match inside a participating LF-split record. */
export function reportSamplePattern(
  lines: readonly string[],
  line: number,
  pattern: DetectionPattern,
  witness: DetectionWitnessSink,
): boolean {
  let offset = 0;
  for (let n = 0; n < line; n++) offset += (lines[n]?.length ?? 0) + 1;
  const match = samplePatternMatch(lines[line] ?? '', pattern, offset);
  if (!match) return false;
  witness(match.id, 'sample', match.start, match.end);
  return true;
}

export function samplePatternMatch(text: string, [id, pattern]: DetectionPattern, offset: number) {
  const match = pattern.exec(text);
  if (!match) return undefined;
  const { start, end } = patternMatchSpan(match, offset);
  return start < end ? { id: typeof id === 'string' ? id : id(match), start, end } : undefined;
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
