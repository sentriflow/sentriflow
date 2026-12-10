import { sampleMarker, type DetectionMarker } from './detectionMarker';

const vendorId = 'arista-eos';

export const aristaEosMarkers: readonly DetectionMarker[] = [
  sampleMarker('arista-eos/mlag-config', vendorId, 86, ['arista-eos/mlag-config', /^mlag\s+configuration/m]),
  sampleMarker('arista-eos/management-api', vendorId, 87, [
    'arista-eos/management-api', /^management\s+api\s+(http-commands|gnmi|netconf|restconf)/m,
  ]),
  sampleMarker('arista-eos/daemon', vendorId, 88, ['arista-eos/daemon', /^daemon\s+\S+/m]),
  sampleMarker('arista-eos/event-handler', vendorId, 89, ['arista-eos/event-handler', /^event-handler\s+\S+/m]),
  sampleMarker('arista-eos/cvx', vendorId, 90, ['cvx-root', /^cvx$/m], ['management-cvx', /^management\s+cvx/m]),
  sampleMarker('arista-eos/vrf-instance', vendorId, 91, ['arista-eos/vrf-instance', /^vrf\s+instance\s+\S+/m]),
  sampleMarker('arista-eos/vxlan-interface', vendorId, 92, ['arista-eos/vxlan-interface', /^interface\s+Vxlan\d*/m]),
  sampleMarker('arista-eos/vxlan-properties', vendorId, 93, [
    'arista-eos/vxlan-properties', /^\s+vxlan\s+(vni|flood\s+vtep|source-interface)/m,
  ]),
  sampleMarker('arista-eos/peer-filter', vendorId, 94, ['arista-eos/peer-filter', /^peer-filter\s+\S+/m]),
  sampleMarker('arista-eos/tap-aggregation', vendorId, 95, ['arista-eos/tap-aggregation', /^tap\s+aggregation/m]),
  sampleMarker('arista-eos/queue-monitor', vendorId, 96, ['arista-eos/queue-monitor', /^queue-monitor\s+(streaming|length)/m]),
  sampleMarker('arista-eos/traffic-policy', vendorId, 97, ['arista-eos/traffic-policy', /^traffic-policy\s+\S+/m]),
  sampleMarker('arista-eos/hardware-counter', vendorId, 98, ['arista-eos/hardware-counter', /^hardware\s+counter\s+feature/m]),
  sampleMarker(
    'arista-eos/platform-statements', vendorId, 99,
    ['management-interface', /^interface\s+Management\d+\s*$/m],
    ['ethernet-interface', /^interface\s+Ethernet\d+\s*$/m],
    ['network-role', /^username\s+\S+.*\brole\s+network-(admin|operator)/m],
    ['virtual-router-mac', /^ip\s+virtual-router\s+mac-address/m],
    ['qsfp-mode', /^transceiver\s+qsfp\s+default-mode/m],
    ['no-aaa-root', /^no\s+aaa\s+root\s*$/m],
    ['device-header', /^!\s*device:\s+\S+\s+\(.*EOS/m],
  ),
  sampleMarker('arista-eos/arista-model', vendorId, 100, ['arista-eos/arista-model', /Arista\s+(DCS|vEOS|CCS)/m]),
  sampleMarker('arista-eos/software-image-version', vendorId, 101, [
    'arista-eos/software-image-version', /^!\s*Software\s+image\s+version:\s+\d+\.\d+\.\d+/m,
  ]),
];
