import {
  compatibilityWeight, reportSampleLine, sampleMarker,
  type DetectionInput, type DetectionMarker, type DetectionWitnessSink,
} from './detectionMarker';

const vendorId = 'huawei-vrp';

const aaaStart = /^aaa\s*$/;
const aaaBody = /^\s+(authentication-scheme|authorization-scheme|local-user)/;

/** Keep the original top-level boundary, including the Huawei comment exception. */
/* @ordinary-helper */
function hasAaaBlock({ lines }: DetectionInput, witness?: DetectionWitnessSink): boolean {
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (aaaStart.test(line)) {
      start = i;
      continue;
    }
    if (start < 0) continue;
    if (aaaBody.test(line)) {
      /* @capture */ if (witness) {
        const name = aaaBody.exec(line)?.[1];
        if (name) {
          reportSampleLine(lines, start, 'aaa', witness);
          reportSampleLine(lines, i, name, witness);
        }
      }
      return true;
    }
    if (line.trim() && !/^\s/.test(line) && !/^#/.test(line)) start = -1;
  }
  return false;
}

export const huaweiVrpMarkers: readonly DetectionMarker[] = [
  sampleMarker('huawei-vrp/sysname', vendorId, 147, ['huawei-vrp/sysname', /^sysname\s+\S+/m]),
  sampleMarker(
    'huawei-vrp/vendor-header',
    vendorId,
    148,
    ['huawei-vrp/vendor-header', /^#\s*(HuaWei|huawei|Huawei)/m],
  ),
  sampleMarker(
    'huawei-vrp/gigabit-ethernet-interface',
    vendorId,
    149,
    ['huawei-vrp/gigabit-ethernet-interface', /^interface\s+GigabitEthernet\s+\d+\/\d+\/\d+/m],
  ),
  sampleMarker(
    'huawei-vrp/high-speed-interface',
    vendorId,
    150,
    ['huawei-vrp/high-speed-interface', /^interface\s+(XGigabitEthernet|40GE|100GE|25GE|10GE|Eth-Trunk)\s*/m],
  ),
  sampleMarker(
    'huawei-vrp/vlanif-interface',
    vendorId,
    151,
    ['huawei-vrp/vlanif-interface', /^interface\s+Vlanif\s*\d+/m],
  ),
  sampleMarker(
    'huawei-vrp/undo-settings',
    vendorId,
    152,
    ['huawei-vrp/undo-settings', /^\s*undo\s+(info-center|shutdown|portswitch|stp|lldp|ntdp)/m],
  ),
  sampleMarker(
    'huawei-vrp/routing-process',
    vendorId,
    153,
    ['ospf', /^ospf\s+\d+\s*$/m],
    ['bgp', /^bgp\s+\d+\s*$/m],
  ),
  sampleMarker('huawei-vrp/isis', vendorId, 154, ['huawei-vrp/isis', /^isis\s+\d+\s*$/m]),
  { id: 'huawei-vrp/aaa-block', vendorId, weight: compatibilityWeight(155), matches: hasAaaBlock },
  sampleMarker(
    'huawei-vrp/user-interface',
    vendorId,
    156,
    ['huawei-vrp/user-interface', /^user-interface\s+(vty|console|current)\s*/m],
  ),
  sampleMarker(
    'huawei-vrp/local-user',
    vendorId,
    157,
    ['huawei-vrp/local-user', /^local-user\s+\S+\s+(password|privilege|service-type)/m],
  ),
  sampleMarker(
    'huawei-vrp/vpn-instance',
    vendorId,
    158,
    ['huawei-vrp/vpn-instance', /^ip\s+vpn-instance\s+\S+/m],
  ),
  sampleMarker(
    'huawei-vrp/hwtacacs',
    vendorId,
    159,
    ['huawei-vrp/hwtacacs', /^hwtacacs-server\s+(template|shared-key)/m],
  ),
  sampleMarker(
    'huawei-vrp/info-center',
    vendorId,
    160,
    ['huawei-vrp/info-center', /^info-center\s+(enable|source|loghost)/m],
  ),
  sampleMarker(
    'huawei-vrp/qos-profile',
    vendorId,
    161,
    [(match) => match[1] === 'drop-profile' ? 'drop-profile' : 'queue-profile', /^(drop-profile|qos\s+queue-profile)\s+\S+/m],
  ),
  sampleMarker(
    'huawei-vrp/port-link-type',
    vendorId,
    162,
    ['huawei-vrp/port-link-type', /^\s*port\s+link-type\s+(access|trunk|hybrid)/m],
  ),
  sampleMarker(
    'huawei-vrp/port-access-vlan',
    vendorId,
    163,
    ['huawei-vrp/port-access-vlan', /^\s*port\s+default\s+vlan\s+\d+/m],
  ),
  sampleMarker(
    'huawei-vrp/port-trunk-vlans',
    vendorId,
    164,
    ['huawei-vrp/port-trunk-vlans', /^\s*port\s+trunk\s+allow-pass\s+vlan\s+/m],
  ),
  sampleMarker(
    'huawei-vrp/display-header',
    vendorId,
    165,
    ['huawei-vrp/display-header', /^#\s*display\s+current-configuration/m],
  ),
  sampleMarker('huawei-vrp/return', vendorId, 166, ['huawei-vrp/return', /^return\s*$/m]),
];
