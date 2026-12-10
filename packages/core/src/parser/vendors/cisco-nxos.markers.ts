import { NXOS_STATEMENT_MARKERS } from './cisco-nxos-statements';
import { sampleMarker, type DetectionMarker, type DetectionPattern } from './detectionMarker';

export { NXOS_STATEMENT_MARKERS } from './cisco-nxos-statements';

const vendorId = 'cisco-nxos';

const statementIds: readonly DetectionPattern[0][] = [
  'version-parentheses', 'switchname', 'copp-profile',
  (match) => 'nxapi-' + match[0].slice('nxapi'.length).trimStart(),
  'userpassphrase', 'password-strength-check',
];
const statementPatterns: readonly DetectionPattern[] = NXOS_STATEMENT_MARKERS.map((pattern, index) => [
  statementIds[index] ?? 'cisco-nxos/shared-statements', pattern,
]);

export const ciscoNxosMarkers: readonly DetectionMarker[] = [
  sampleMarker('cisco-nxos/feature', vendorId, 80, ['cisco-nxos/feature', /^feature\s+\w+/m]),
  sampleMarker('cisco-nxos/vdc', vendorId, 81, ['cisco-nxos/vdc', /^vdc\s+\w+/m]),
  sampleMarker('cisco-nxos/install-feature-set', vendorId, 82, ['cisco-nxos/install-feature-set', /^install\s+feature-set/m]),
  sampleMarker('cisco-nxos/vrf-context', vendorId, 83, ['cisco-nxos/vrf-context', /^vrf\s+context\s+\S+/m]),
  sampleMarker('cisco-nxos/vpc-domain', vendorId, 84, ['cisco-nxos/vpc-domain', /^vpc\s+domain\s+\d+/m]),
  sampleMarker('cisco-nxos/shared-statements', vendorId, 85, ...statementPatterns),
];
