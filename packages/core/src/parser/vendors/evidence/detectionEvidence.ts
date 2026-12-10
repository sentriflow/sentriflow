import { createDetectionSelector, type DetectionObservation } from '../detect';
import { compatibilityWeight } from '../detectionMarker';
import { createDetectionMarkers } from '../detectionRegistry';
import { getVendor, type DetectionConfidence, type VendorDetectionResult } from '../index';

export interface VendorDetectionMatch {
  readonly markerId: string;
  readonly vendorId: string | null;
  readonly unsupportedLabel?: string;
  readonly note: string;
  readonly rank: number | null;
  readonly weight: number | null;
  readonly lines: readonly number[];
}

export interface VendorDetectionExplanation {
  readonly selection: VendorDetectionResult;
  readonly matches: readonly VendorDetectionMatch[];
  readonly runnerUp: VendorDetectionMatch | null;
  readonly margin: number | null;
  /** Advisory confidence. The original confidence lives in selection. */
  readonly confidence: DetectionConfidence;
}

const CLOSE_MARGIN = 1;
const GATE_NOTES: Readonly<Record<string, string>> = {
  'xml-terminal': 'XML document format',
  'shared-junos-vyos-set': 'Junos and VyOS set-form syntax',
  'unshared-set-tail': 'Vendor-specific statement beyond the sample',
  'strong-ios': 'Cisco IOS syntax',
  'weak-ios': 'Generic IOS-like commands',
  'no-marker': 'No vendor-specific markers matched',
};

let selector: ReturnType<typeof createDetectionSelector> | undefined;

function lineIndices(configText: string, observations: readonly DetectionObservation[]): ReadonlyMap<number, number> {
  const offsets = new Set<number>();
  for (const { spans } of observations) {
    for (const { start, end } of spans) {
      offsets.add(start);
      offsets.add(end - 1);
    }
  }
  const lines = new Map<number, number>();
  let line = 0;
  let cursor = 0;
  for (const offset of [...offsets].sort((left, right) => left - right)) {
    while (cursor < offset) {
      const unit = configText.charCodeAt(cursor++);
      // At CR, read one more code unit to count a CRLF only when its LF is passed.
      if (unit === 10 || (unit === 13 && configText.charCodeAt(cursor) !== 10)) line++;
    }
    lines.set(offset, line);
  }
  return lines;
}

function matchEvidence(observation: DetectionObservation, lineAt: ReadonlyMap<number, number>): VendorDetectionMatch {
  const { id, spans, vendorId, weight, unsupportedLabel } = observation;
  const lines = new Set<number>();
  for (const { start, end } of spans) {
    const first = lineAt.get(start);
    const last = lineAt.get(end - 1);
    if (first === undefined || last === undefined) throw new Error('Missing vendor detection witness coordinates');
    for (let line = first; line <= last; line++) lines.add(line);
  }
  const note = unsupportedLabel
    ? 'Unsupported syntax for ' + unsupportedLabel
    : GATE_NOTES[id] ?? id.slice(id.lastIndexOf('/') + 1).replaceAll('-', ' ');
  return {
    markerId: id,
    vendorId,
    ...(unsupportedLabel === undefined ? {} : { unsupportedLabel }),
    note,
    // Compatibility rank and weight reverse the same ordered positions.
    rank: weight === null ? null : compatibilityWeight(weight),
    weight,
    lines: [...lines].sort((left, right) => left - right),
  };
}

/** Explain the legacy selection using marker names and source lines. */
export function explainVendorDetection(configText: string): VendorDetectionExplanation {
  selector ??= createDetectionSelector(createDetectionMarkers(), getVendor);
  const observations: DetectionObservation[] = [];
  const selection = selector.withEvidence(configText, (observation) => {
    // A rejected tail gate has no selected vendor or comparable rank.
    if (observation.selected || observation.weight !== null) observations.push(observation);
  });
  const lineAt = lineIndices(configText, observations);
  const matches = observations.map((observation) => matchEvidence(observation, lineAt));
  const winner = matches[0];
  const runnerUp = winner?.rank != null
    ? matches.find(({ vendorId, rank }) => vendorId !== null && vendorId !== winner.vendorId && rank !== null) ?? null
    : null;
  const margin = winner?.rank != null && runnerUp?.rank != null ? runnerUp.rank - winner.rank : null;
  const confidence = selection.confidence === 'high' && margin !== null && margin <= CLOSE_MARGIN ? 'low' : selection.confidence;
  return { selection, matches, runnerUp, margin, confidence };
}
