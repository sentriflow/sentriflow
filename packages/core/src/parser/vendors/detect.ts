import type { VendorSchema } from '../VendorSchema';
import { looksLikeXml } from '../xmlFormat';
import { IOS_STRONG_PATTERNS, IOS_WEAK_PATTERNS, PANOS_XML_MARKERS, UNSUPPORTED_PLATFORMS } from './detectionGates';
import {
  compatibilityWeight, matchesPattern, reportPatternMatch, type DetectionInput, type DetectionMarker, type DetectionWitnessSink,
} from './detectionMarker';
import { detectionSample } from './detectionSample';
import { matchSetFormVendor, SHARED_SET_STATEMENT, VYOS_SET_MARKERS } from './detectionSetForm';
import type { VendorDetectionResult } from './index';

const XML_WEIGHT = /* @__PURE__ */ compatibilityWeight(1);
const SHARED_SET_WEIGHT = /* @__PURE__ */ compatibilityWeight(59);
const FOOTER_LENGTH = 4000;
const TAIL_SET = /^set\s/m;
const VYOS_ETHERNET_SET_ALTERNATIVE = /^interfaces\s+ethernet$/;

const UNSUPPORTED_IDS = [
  'unsupported-cisco-asa', 'unsupported-junos-xml', 'unsupported-cisco-iosxr', 'unsupported-dell-os9', 'unsupported-nvue-yaml',
];
const UNSUPPORTED_PATTERN_IDS: Readonly<Record<string, readonly string[]>> = {
  'unsupported-junos-xml': ['configuration-root', 'junos-namespace'],
  'unsupported-dell-os9': ['boot-system', 'stack-unit', 'fortygige-interface'],
};
const GATE_IDS = {
  xml: 'xml-terminal',
  sharedSet: 'shared-junos-vyos-set',
  unsharedSet: 'unshared-set-tail',
  strongIos: 'strong-ios',
  weakIos: 'weak-ios',
  noMarker: 'no-marker',
} as const;
const XML_MARKER_IDS = ['config-version-attribute', 'own-device-entry', 'device-config-element'];
const STRONG_IOS_IDS = [
  'building-configuration', 'current-configuration', 'service-style', 'version', 'boot-start',
  'license', 'numbered-line', 'ios-interface', 'numbered-router',
];
const WEAK_IOS_IDS = ['hostname', 'generic-interface', 'ip-command', 'enable-command', 'port-setting'];

interface SourceSpan {
  readonly id: string;
  readonly start: number;
  readonly end: number;
}

export interface DetectionObservation {
  readonly id: string;
  readonly vendorId: string | null;
  readonly weight: number | null;
  readonly selected: boolean;
  readonly spans: readonly SourceSpan[];
  readonly unsupportedLabel?: string;
}

type Observe = (observation: DetectionObservation) => void;
type VendorResolver = (id: string) => VendorSchema;

type DecisionKind = 'marker' | 'shared-only' | 'unknown-xml' | 'unsupported' | 'strong-ios' | 'weak-ios' | 'no-marker';
interface Decision {
  readonly id: string;
  readonly vendor: VendorSchema | null;
  readonly kind: DecisionKind;
  readonly weight?: number;
  readonly unsupportedLabel?: string;
}

interface ResolvedMarker {
  readonly marker: DetectionMarker;
  readonly decision: Decision;
}

function resolveMarkers(
  markers: readonly DetectionMarker[],
  resolveVendor: VendorResolver,
  omitted: ReadonlySet<string> | undefined,
): ResolvedMarker[] {
  const reservedIds = new Set<string>([...Object.values(GATE_IDS), ...UNSUPPORTED_IDS]);
  const ids = new Set<string>();
  const weights = new Set<number>();
  return [...markers].sort((left, right) => right.weight - left.weight).flatMap((marker) => {
    const { id, vendorId, weight } = marker;
    if (reservedIds.has(id)) throw new Error('Reserved vendor detection ID: ' + id);
    if (ids.has(id) || weights.has(weight)) throw new Error('Duplicate vendor detection marker: ' + id);
    if (!Number.isInteger(weight) || weight >= XML_WEIGHT || weight < compatibilityWeight(166) || weight === SHARED_SET_WEIGHT) {
      throw new Error('Invalid vendor detection weight for ' + id);
    }
    ids.add(id);
    weights.add(weight);
    if (omitted?.has(id)) return [];
    return [{ marker, decision: { id, vendor: resolveVendor(vendorId), kind: 'marker', weight } }];
  });
}

type ExamineMarker = (decision: Decision | undefined, selected: boolean) => void;

function firstMarker(
  markers: readonly ResolvedMarker[],
  input: DetectionInput,
  witness?: DetectionWitnessSink,
  examine?: ExamineMarker,
): Decision | undefined {
  let winner: Decision | undefined;
  for (const { marker, decision } of markers) {
    const matched = marker.matches(input, witness);
    if (matched && !examine) return decision;
    examine?.(matched ? decision : undefined, matched && winner === undefined);
    if (matched) winner ??= decision;
  }
  return winner;
}

function firstPattern(
  text: string,
  patterns: readonly RegExp[],
  witness: DetectionWitnessSink | undefined,
  id: string,
  constituentIds?: readonly string[],
): boolean {
  if (!witness) return patterns.some((pattern) => pattern.test(text));
  for (const [index, pattern] of patterns.entries()) {
    if (matchesPattern(text, pattern, constituentIds?.[index] ?? id, witness)) return true;
  }
  return false;
}

function reportXml(sample: string, witness: DetectionWitnessSink | undefined): void {
  if (!witness) return;
  const start = sample.length - sample.trimStart().length;
  const tag = sample.slice(start);
  const id = tag.startsWith('<?xml') ? 'xml-prolog'
    : tag.startsWith('<!--') ? 'xml-comment'
    : /^<!DOCTYPE\s/i.test(tag) ? 'xml-doctype' : 'xml-root';
  witness(id, 'sample', start, start + 1);
}

function confidence(decision: Decision): VendorDetectionResult {
  const { vendor, kind } = decision;
  switch (kind) {
    case 'unsupported':
      return { vendor, confidence: 'none', reason: 'Looks like ' + decision.unsupportedLabel + ', which is not yet supported' };
    case 'unknown-xml':
      return { vendor, confidence: 'none', reason: 'XML configuration not recognised; only PAN-OS XML is supported' };
    case 'shared-only':
      return { vendor, confidence: 'low', reason: 'Set-form statements that both JunOS and VyOS/EdgeOS write, with no marker for either; assuming JunOS, but it may be VyOS' };
    case 'strong-ios':
      return { vendor, confidence: 'high', reason: 'Matched Cisco IOS syntax patterns' };
    case 'weak-ios':
      return { vendor, confidence: 'low', reason: 'Only generic IOS-like commands found; vendor may be wrong' };
    case 'marker':
      return { vendor, confidence: 'high', reason: 'Matched ' + vendor?.name + ' syntax patterns' };
    case 'no-marker':
      return { vendor, confidence: 'none', reason: 'No vendor-specific syntax recognised' };
  }
}

interface SampleSegment {
  readonly sourceStart: number;
  readonly sampleStart: number;
  readonly length: number;
}

function createWitness(
  spans: SourceSpan[],
  segments: SampleSegment[],
  footerStart: number,
): DetectionWitnessSink {
  return (id, region, start, end) => {
    if (region === 'sample') {
      for (const segment of segments) {
        const first = Math.max(start, segment.sampleStart);
        const last = Math.min(end, segment.sampleStart + segment.length);
        if (first < last) {
          const offset = segment.sourceStart - segment.sampleStart;
          spans.push({ id, start: first + offset, end: last + offset });
        }
      }
    } else if (start < end) {
      const offset = region === 'footer' ? footerStart : 0;
      spans.push({ id, start: start + offset, end: end + offset });
    }
  };
}

function setFormConstituent(vendor: string, pattern: RegExp, match: RegExpExecArray): string {
  if (vendor === 'vyos') {
    if (pattern === VYOS_SET_MARKERS[0] && VYOS_ETHERNET_SET_ALTERNATIVE.test(match[1] ?? '')) {
      return 'vyos-ethernet-interface';
    }
    return 'vyos-set-specific';
  }
  return match[1]?.trim() === 'version' ? 'junos-set-version' : 'junos-set-specific';
}

function reportSetForm(witness: DetectionWitnessSink | undefined) {
  if (!witness) return undefined;
  return (vendor: string, offset: number, line: string, pattern: RegExp) => {
    const match = pattern.exec(line);
    if (match) reportPatternMatch(match, setFormConstituent(vendor, pattern, match), witness, 'source', offset);
  };
}

/**
 * Build the internal selector with the canonical registry. Tests can build a
 * second selector with omitted markers or conditional gates or with perturbed
 * weights. The no-marker result is the unconditional fallback.
 */
export function createDetectionSelector(
  markers: readonly DetectionMarker[],
  resolveVendor: VendorResolver,
  omitted?: ReadonlySet<string>,
) {
  const ranked = resolveMarkers(markers, resolveVendor, omitted);
  const beforeShared = ranked.filter(({ marker }) => marker.weight > SHARED_SET_WEIGHT);
  const afterShared = ranked.filter(({ marker }) => marker.weight < SHARED_SET_WEIGHT);
  const ios = resolveVendor('cisco-ios');
  const junos = resolveVendor('juniper-junos');
  const vyos = resolveVendor('vyos');
  const panos = resolveVendor('paloalto-panos');
  const allowXml = !omitted?.has(GATE_IDS.xml);
  const allowShared = !omitted?.has(GATE_IDS.sharedSet);
  const allowTail = !omitted?.has(GATE_IDS.unsharedSet);
  const allowStrongIos = !omitted?.has(GATE_IDS.strongIos);
  const allowWeakIos = !omitted?.has(GATE_IDS.weakIos);
  const unsupported = UNSUPPORTED_PLATFORMS.map(({ name, patterns }, index) => {
    const id = UNSUPPORTED_IDS[index];
    if (id === undefined) throw new Error('Missing detection ID for ' + name);
    return { id, name, patterns };
  }).filter(({ id }) => !omitted?.has(id));

  function select(configText: string, checkConfidence: boolean, observe?: Observe, collectBand = false): Decision {
    const segments: SampleSegment[] | undefined = observe ? [] : undefined;
    const sample = detectionSample(configText, segments && ((sourceStart, sampleStart, length) => {
      segments.push({ sourceStart, sampleStart, length });
    }));
    let lines: string[] | undefined;
    let footer: string | undefined;
    const input: DetectionInput = {
      sample,
      get lines() { return lines ??= sample.split('\n'); },
      get footer() { return footer ??= configText.slice(-FOOTER_LENGTH); },
    };

    const spans = observe ? [] as SourceSpan[] : undefined;
    const witness = spans && segments && createWitness(spans, segments, Math.max(0, configText.length - FOOTER_LENGTH));
    function report(decision: Decision, selected: boolean, sourceSpans: readonly SourceSpan[]): void {
      observe?.({
        id: decision.id, vendorId: decision.vendor?.id ?? null, weight: decision.weight ?? null,
        selected, spans: sourceSpans,
        ...(decision.unsupportedLabel === undefined ? {} : { unsupportedLabel: decision.unsupportedLabel }),
      });
    }
    function finish(decision: Decision): Decision {
      if (observe) report(decision, true, spans ?? []);
      return decision;
    }

    // Fixed rows are comparable within the winning band. Give each successful row its own spans.
    const examine: ExamineMarker | undefined = collectBand && spans ? (decision, selected) => {
      if (decision) report(decision, selected, spans.splice(0));
      else spans.length = 0;
    } : undefined;

    if (checkConfidence) {
      for (const { id, name, patterns } of unsupported) {
        if (firstPattern(sample, patterns, witness, id, witness && UNSUPPORTED_PATTERN_IDS[id])) {
          return finish({ id, vendor: null, kind: 'unsupported', unsupportedLabel: name });
        }
      }
    }

    if (allowXml && looksLikeXml(sample)) {
      reportXml(sample, witness);
      const vendor = firstPattern(sample, PANOS_XML_MARKERS, witness, GATE_IDS.xml, XML_MARKER_IDS) ? panos : null;
      return finish({ id: GATE_IDS.xml, vendor, kind: vendor ? 'marker' : 'unknown-xml', weight: XML_WEIGHT });
    }

    const high = firstMarker(beforeShared, input, witness, examine);
    if (high) return examine ? high : finish(high);

    if (allowShared && SHARED_SET_STATEMENT.test(sample)) {
      if (witness) {
        const match = SHARED_SET_STATEMENT.exec(sample);
        if (match) reportPatternMatch(match, 'shared-' + match[1], witness, 'sample');
      }
      const vendor = matchSetFormVendor(configText, reportSetForm(witness));
      return finish({
        id: GATE_IDS.sharedSet,
        vendor: vendor === 'vyos' ? vyos : junos,
        kind: vendor ? 'marker' : 'shared-only',
        weight: SHARED_SET_WEIGHT,
      });
    }

    const low = firstMarker(afterShared, input, witness, examine);
    if (low) return examine ? low : finish(low);

    if (allowTail && matchesPattern(sample, TAIL_SET, 'sample-set-statement', witness)) {
      const vendor = matchSetFormVendor(configText, reportSetForm(witness));
      if (vendor) return finish({ id: GATE_IDS.unsharedSet, vendor: vendor === 'vyos' ? vyos : junos, kind: 'marker' });
      if (observe && spans) {
        observe({ id: GATE_IDS.unsharedSet, vendorId: null, weight: null, selected: false, spans: [...spans] });
        spans.length = 0;
      }
    }

    if (checkConfidence) {
      if (allowStrongIos && firstPattern(sample, IOS_STRONG_PATTERNS, witness, GATE_IDS.strongIos, STRONG_IOS_IDS)) {
        return finish({ id: GATE_IDS.strongIos, vendor: ios, kind: 'strong-ios' });
      }
      if (allowWeakIos && firstPattern(sample, IOS_WEAK_PATTERNS, witness, GATE_IDS.weakIos, WEAK_IOS_IDS)) {
        return finish({ id: GATE_IDS.weakIos, vendor: ios, kind: 'weak-ios' });
      }
    }
    return finish({ id: GATE_IDS.noMarker, vendor: null, kind: 'no-marker' });
  }

  return {
    markers: ranked.map(({ marker }) => marker) as readonly DetectionMarker[],
    withConfidence(configText: string, observe?: Observe): VendorDetectionResult {
      return confidence(select(configText, true, observe));
    },
    withEvidence(configText: string, observe: Observe): VendorDetectionResult {
      return confidence(select(configText, true, observe, true));
    },
    compatible(configText: string, observe?: Observe): VendorSchema {
      return select(configText, false, observe).vendor ?? ios;
    },
  };
}
