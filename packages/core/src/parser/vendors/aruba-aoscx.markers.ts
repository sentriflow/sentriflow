import { sampleMarker, type DetectionMarker } from './detectionMarker';

const vendorId = 'aruba-aoscx';

export const arubaAosCxMarkers: readonly DetectionMarker[] = [
  sampleMarker('aruba-aoscx/version-header', vendorId, 69, ['aruba-aoscx/version-header', /^!Version\s+ArubaOS-CX/m]),
  sampleMarker('aruba-aoscx/interface-slot-port', vendorId, 70, [
    'aruba-aoscx/interface-slot-port', /^interface\s+\d+\/\d+\/\d+/m,
  ]),
  sampleMarker('aruba-aoscx/interface-vlan', vendorId, 71, [
    'aruba-aoscx/interface-vlan', /^\s+vlan\s+(access|trunk\s+(native|allowed))\s+\d+/m,
  ]),
  sampleMarker('aruba-aoscx/lag-interface', vendorId, 72, ['aruba-aoscx/lag-interface', /^interface\s+lag\s+\d+/m]),
  sampleMarker('aruba-aoscx/vsx-or-sync', vendorId, 73, ['vsx', /^vsx\s*$/m], ['vsx-sync', /^vsx-sync\s+/m]),
];
