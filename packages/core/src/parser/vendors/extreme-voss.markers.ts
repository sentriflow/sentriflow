import {
  compatibilityWeight, reportSamplePattern, sampleMarker,
  type DetectionInput, type DetectionMarker, type DetectionWitnessSink,
} from './detectionMarker';

const vendorId = 'extreme-voss';

const isisStart = /^router\s+isis/;
const spbm = /spbm\s+\d+/;

/** The original bounded walk checks for SPBM before leaving on a top-level command. */
/* @ordinary-helper */
function hasIsisSpbm({ lines }: DetectionInput, witness?: DetectionWitnessSink): boolean {
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (isisStart.test(line)) {
      start = i;
      continue;
    }
    if (start < 0) continue;
    if (spbm.test(line)) {
      /* @capture */ if (witness) {
        reportSamplePattern(lines, start, ['router-isis', isisStart], witness);
        reportSamplePattern(lines, i, ['spbm', spbm], witness);
      }
      return true;
    }
    if (line.trim() && !/^\s/.test(line) && !/^!/.test(line)) start = -1;
  }
  return false;
}

export const extremeVossMarkers: readonly DetectionMarker[] = [
  sampleMarker(
    'extreme-voss/vlan-create',
    vendorId,
    117,
    ['extreme-voss/vlan-create', /^vlan\s+create\s+\d+\s+type\s+(port-mstprstp|spbm-bvlan)/m],
  ),
  sampleMarker(
    'extreme-voss/vlan-members',
    vendorId,
    118,
    ['extreme-voss/vlan-members', /^vlan\s+members\s+\d+\s+\d+\/\d+/m],
  ),
  sampleMarker(
    'extreme-voss/vlan-i-sid',
    vendorId,
    119,
    ['extreme-voss/vlan-i-sid', /^vlan\s+i-sid\s+\d+\s+\d+/m],
  ),
  { id: 'extreme-voss/router-isis-spbm', vendorId, weight: compatibilityWeight(120), matches: hasIsisSpbm },
  sampleMarker(
    'extreme-voss/spbm-settings',
    vendorId,
    121,
    ['extreme-voss/spbm-settings', /^spbm\s+\d+\s+(b-vid|nick-name|sys-id)/m],
  ),
  sampleMarker(
    'extreme-voss/i-sid-vlan',
    vendorId,
    122,
    ['extreme-voss/i-sid-vlan', /^i-sid\s+\d+\s+(vlan|elan-transparent)/m],
  ),
  sampleMarker(
    'extreme-voss/gigabit-ethernet-interface',
    vendorId,
    123,
    ['extreme-voss/gigabit-ethernet-interface', /^interface\s+GigabitEthernet\s+\d+\/\d+$/m],
  ),
  sampleMarker(
    'extreme-voss/mlt-interface',
    vendorId,
    124,
    ['extreme-voss/mlt-interface', /^interface\s+mlt\s+\d+/m],
  ),
  sampleMarker(
    'extreme-voss/mlt-setting',
    vendorId,
    125,
    ['extreme-voss/mlt-setting', /^mlt\s+\d+\s+(enable|name|member)/m],
  ),
  sampleMarker(
    'extreme-voss/lacp-setting',
    vendorId,
    126,
    ['extreme-voss/lacp-setting', /^lacp\s+(enable|key|aggregation-wait-time)/m],
  ),
  sampleMarker(
    'extreme-voss/dvr-setting',
    vendorId,
    127,
    ['extreme-voss/dvr-setting', /^dvr\s+(leaf|controller|domain-id)/m],
  ),
  sampleMarker(
    'extreme-voss/cfm-setting',
    vendorId,
    128,
    ['extreme-voss/cfm-setting', /^cfm\s+(spbm\s+mip|spbm\s+level|enable)/m],
  ),
  sampleMarker(
    'extreme-voss/snmp-server-name',
    vendorId,
    129,
    ['extreme-voss/snmp-server-name', /^snmp-server\s+name\s+["']?\S+["']?/m],
  ),
  sampleMarker(
    'extreme-voss/boot-config-flags',
    vendorId,
    130,
    ['extreme-voss/boot-config-flags', /^boot\s+config\s+flags\s+/m],
  ),
  sampleMarker(
    'extreme-voss/sys-name',
    vendorId,
    131,
    ['extreme-voss/sys-name', /^sys\s+name\s+["']?\S+["']?/m],
  ),
];
