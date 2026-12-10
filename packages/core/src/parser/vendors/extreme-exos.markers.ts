import { sampleMarker, type DetectionMarker } from './detectionMarker';

const vendorId = 'extreme-exos';

export const extremeExosMarkers: readonly DetectionMarker[] = [
  sampleMarker(
    'extreme-exos/create-vlan',
    vendorId,
    102,
    ['extreme-exos/create-vlan', /^create\s+vlan\s+["']?\w+["']?\s*(tag\s+\d+)?/m],
  ),
  sampleMarker(
    'extreme-exos/configure-vlan',
    vendorId,
    103,
    ['extreme-exos/configure-vlan', /^configure\s+vlan\s+["']?\w+["']?\s+(ipaddress|add\s+ports|tag)/m],
  ),
  sampleMarker(
    'extreme-exos/snmp-sysname',
    vendorId,
    104,
    ['extreme-exos/snmp-sysname', /^configure\s+snmp\s+sysname\s+/m],
  ),
  sampleMarker(
    'extreme-exos/enable-sharing',
    vendorId,
    105,
    ['extreme-exos/enable-sharing', /^enable\s+sharing\s+\d+:\d+\s+grouping\s+/m],
  ),
  sampleMarker(
    'extreme-exos/create-eaps',
    vendorId,
    106,
    ['extreme-exos/create-eaps', /^create\s+eaps\s+\S+/m],
  ),
  sampleMarker(
    'extreme-exos/configure-sntp',
    vendorId,
    107,
    ['extreme-exos/configure-sntp', /^configure\s+sntp-client\s+/m],
  ),
  sampleMarker(
    'extreme-exos/enable-sntp',
    vendorId,
    108,
    ['extreme-exos/enable-sntp', /^enable\s+sntp-client/m],
  ),
  sampleMarker(
    'extreme-exos/configure-port',
    vendorId,
    109,
    ['extreme-exos/configure-port', /^configure\s+ports?\s+\d+:\d+/m],
  ),
  sampleMarker(
    'extreme-exos/enable-jumbo',
    vendorId,
    110,
    ['extreme-exos/enable-jumbo', /^enable\s+jumbo-frame\s+ports\s+/m],
  ),
  sampleMarker(
    'extreme-exos/configure-ip-mtu',
    vendorId,
    111,
    ['extreme-exos/configure-ip-mtu', /^configure\s+ip-mtu\s+\d+\s+vlan\s+/m],
  ),
  sampleMarker(
    'extreme-exos/virtual-router',
    vendorId,
    112,
    [(match) => match[1] + '-vr', /^(create|configure)\s+vr\s+\S+/m],
  ),
  sampleMarker(
    'extreme-exos/mlag-peer',
    vendorId,
    113,
    [(match) => match[1] + '-peer', /^(create|configure)\s+mlag\s+peer\s+/m],
  ),
  sampleMarker(
    'extreme-exos/stacking',
    vendorId,
    114,
    ['enable-stacking', /^enable\s+stacking$/m],
    ['stacking-node-address', /^configure\s+stacking\s+node-address/m],
  ),
  sampleMarker(
    'extreme-exos/elrp-client',
    vendorId,
    115,
    ['extreme-exos/elrp-client', /^enable\s+elrp-client/m],
  ),
  sampleMarker(
    'extreme-exos/default-vlan',
    vendorId,
    116,
    ['extreme-exos/default-vlan', /^configure\s+vlan\s+Default\s+delete\s+ports/m],
  ),
];
