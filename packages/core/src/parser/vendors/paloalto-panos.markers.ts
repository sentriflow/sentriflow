import {
  compatibilityWeight, reportSampleLine, sampleMarker,
  type DetectionMarker, type DetectionPattern, type DetectionWitnessSink,
} from './detectionMarker';

const vendorId = 'paloalto-panos';
/* @ordinary-pattern */
const networkStart: DetectionPattern = ['network', /^\s*network\s*\{/];
/* @ordinary-pattern */
const networkContents: DetectionPattern = [
  (match) => match[1]?.startsWith('ethernet') ? 'ethernet-interface' : match[1] ?? 'network-contents',
  /(ethernet\d+\/\d+|zone|virtual-router)/,
];
/* @ordinary-pattern */
const rulesStart: DetectionPattern = [(match) => match[1] + '-block', /^\s*(security|nat)\s*\{/];
/* @ordinary-pattern */
const rulesContents: DetectionPattern = ['rules-block', /rules\s*\{/];
/* @ordinary-pattern */
const profilesStart: DetectionPattern = ['profiles-block', /^\s*profiles\s*\{/];
/* @ordinary-pattern */
const profilesContents: DetectionPattern = [
  (match) => match[1] ?? 'profile-contents',
  /(virus|spyware|vulnerability|url-filtering|wildfire-analysis)/,
];

function reportBlockLine(
  lines: readonly string[], index: number, [id, pattern]: DetectionPattern, witness: DetectionWitnessSink,
): void {
  if (typeof id === 'string') {
    reportSampleLine(lines, index, id, witness);
  } else {
    const match = pattern.exec(lines[index] ?? '');
    if (match) reportSampleLine(lines, index, id(match), witness);
  }
}

/** The legacy brace walk tests the body before discarding a closing line. */
/* @ordinary-helper */
function hasBlockContents(
  lines: readonly string[], opening: DetectionPattern, contents: DetectionPattern, witness?: DetectionWitnessSink,
): boolean {
  const [, begins] = opening;
  const [, body] = contents;
  let start = -1;
  let depth = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (begins.test(line)) {
      start = i;
      depth = 1;
      continue;
    }
    if (start < 0) continue;
    depth += (line.match(/\{/g) || []).length;
    depth -= (line.match(/\}/g) || []).length;
    if (body.test(line)) {
      /* @capture */ if (witness) {
        reportBlockLine(lines, start, opening, witness);
        reportBlockLine(lines, i, contents, witness);
      }
      return true;
    }
    if (depth <= 0) start = -1;
  }
  return false;
}

export const paloAltoPanosMarkers: readonly DetectionMarker[] = [
  sampleMarker(
    'paloalto-panos/top-level-block',
    vendorId,
    38,
    ['paloalto-panos/top-level-block', /^\s*(deviceconfig|rulebase|mgt-config|vsys\d*)\s*\{/m],
  ),
  {
    id: 'paloalto-panos/network-contents',
    vendorId,
    weight: compatibilityWeight(39),
    matches({ lines }, witness) { return hasBlockContents(lines, networkStart, networkContents, witness); },
  },
  sampleMarker(
    'paloalto-panos/set-device-path',
    vendorId,
    40,
    ['paloalto-panos/set-device-path', /^set\s+(deviceconfig|rulebase|network\s+interface\s+ethernet|address|zone)\s+/m],
  ),
  sampleMarker(
    'paloalto-panos/set-service-object',
    vendorId,
    41,
    ['paloalto-panos/set-service-object', /^set\s+service\s+\S+\s+protocol\s+(tcp|udp)/m],
  ),
  sampleMarker(
    'paloalto-panos/set-management-path',
    vendorId,
    42,
    ['paloalto-panos/set-management-path', /^set\s+(profiles|mgt-config|vsys\d*|device-group|template|template-stack|shared)\s+/m],
  ),
  {
    id: 'paloalto-panos/security-or-nat-rules',
    vendorId,
    weight: compatibilityWeight(43),
    matches({ lines }, witness) { return hasBlockContents(lines, rulesStart, rulesContents, witness); },
  },
  {
    id: 'paloalto-panos/profile-contents',
    vendorId,
    weight: compatibilityWeight(44),
    matches({ lines }, witness) { return hasBlockContents(lines, profilesStart, profilesContents, witness); },
  },
  sampleMarker(
    'paloalto-panos/global-protect',
    vendorId,
    45,
    ['paloalto-panos/global-protect', /^\s*global-protect\s*\{/m],
  ),
  sampleMarker(
    'paloalto-panos/panorama-block',
    vendorId,
    46,
    ['paloalto-panos/panorama-block', /^\s*(device-group|template|template-stack|shared)\s*\{/m],
  ),
];
