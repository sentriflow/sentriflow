import { compatibilityWeight, matchesPattern, sampleMarker, type DetectionMarker } from './detectionMarker';

const vendorId = 'cumulus-linux';
const bridgeVids = /^\s+bridge-vids\s+/m;
const bridgePvid = /^\s+bridge-pvid\s+/m;

export const cumulusLinuxMarkers: readonly DetectionMarker[] = [
  sampleMarker(
    'cumulus-linux/nclu-command',
    vendorId,
    5,
    [(match) => 'net-' + match[1] + '-' + match[2], /^net\s+(add|del)\s+(interface|bgp|ospf|vlan|bond|bridge|clag|routing|loopback)\s+/m],
  ),
  sampleMarker(
    'cumulus-linux/nvue-command',
    vendorId,
    6,
    [(match) => 'nv-' + match[1] + '-' + match[2], /^nv\s+(set|unset)\s+(interface|router|bridge|vrf|system|service|evpn|nve|qos)\s+/m],
  ),
  sampleMarker(
    'cumulus-linux/nvue-config-action',
    vendorId,
    7,
    ['cumulus-linux/nvue-config-action', /^nv\s+config\s+(apply|save|diff|patch|replace)/m],
  ),
  sampleMarker(
    'cumulus-linux/swp-interface',
    vendorId,
    8,
    ['auto-swp', /^auto\s+swp\d+/m],
    ['iface-swp', /^iface\s+swp\d+/m],
  ),
  sampleMarker(
    'cumulus-linux/clag-peer',
    vendorId,
    9,
    ['net-add-clag-peer', /^net\s+add\s+clag\s+peer/m],
    ['clagd-setting', /^clagd-/m],
  ),
  {
    id: 'cumulus-linux/bridge-vids-and-pvid',
    vendorId: 'cumulus-linux',
    weight: compatibilityWeight(10),
    matches({ sample }, witness) {
      if (!bridgeVids.test(sample) || !bridgePvid.test(sample)) return false;
      /* @capture */ if (witness) {
        matchesPattern(sample, bridgeVids, 'bridge-vids', witness);
        matchesPattern(sample, bridgePvid, 'bridge-pvid', witness);
      }
      return true;
    },
  },
  sampleMarker(
    'cumulus-linux/vlan-aware-bridge',
    vendorId,
    11,
    ['cumulus-linux/vlan-aware-bridge', /^\s+bridge-vlan-aware\s+yes/m],
  ),
  sampleMarker(
    'cumulus-linux/peerlink-interface',
    vendorId,
    12,
    ['auto-peerlink', /^auto\s+peerlink/m],
    ['iface-peerlink', /^iface\s+peerlink/m],
  ),
  sampleMarker('cumulus-linux/clag-id', vendorId, 13, ['cumulus-linux/clag-id', /^\s+clag-id\s+\d+/m]),
  sampleMarker(
    'cumulus-linux/vlan-raw-device',
    vendorId,
    14,
    ['cumulus-linux/vlan-raw-device', /^\s+vlan-raw-device\s+/m],
  ),
  sampleMarker(
    'cumulus-linux/frr-config',
    'cumulus-linux',
    15,
    [(match) => 'frr-' + match[1], /^frr\s+(version|defaults)\b/m],
    ['integrated-vtysh', /^service\s+integrated-vtysh-config/m],
  ),
];
