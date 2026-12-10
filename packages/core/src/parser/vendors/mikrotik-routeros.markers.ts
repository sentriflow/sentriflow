import { compatibilityWeight, matchesPattern, sampleMarker, type DetectionMarker } from './detectionMarker';

const vendorId = 'mikrotik-routeros';
const addProperties = /^add\s+[a-z-]+=\S+.*[a-z-]+=\S+/m;
const slashPath = /^\/[a-z]/m;

export const mikrotikRouterOsMarkers: readonly DetectionMarker[] = [
  sampleMarker(
    'mikrotik-routeros/interface-path',
    'mikrotik-routeros',
    16,
    ['mikrotik-routeros/interface-path', /^\/interface\s+(ethernet|vlan|bridge|wireless|bonding|wireguard)/m],
  ),
  sampleMarker(
    'mikrotik-routeros/ip-path',
    vendorId,
    17,
    ['mikrotik-routeros/ip-path', /^\/ip\s+(address|firewall|route|dns|pool|dhcp-server|dhcp-client|service)/m],
  ),
  sampleMarker(
    'mikrotik-routeros/system-identity',
    vendorId,
    18,
    ['mikrotik-routeros/system-identity', /^\/system\s+identity/m],
  ),
  sampleMarker(
    'mikrotik-routeros/routing-path',
    vendorId,
    19,
    ['mikrotik-routeros/routing-path', /^\/routing\s+(bgp|ospf|filter|bfd|id)/m],
  ),
  sampleMarker(
    'mikrotik-routeros/user-path',
    vendorId,
    20,
    ['user-root', /^\/user\s*$/m],
    ['user-group', /^\/user\s+group/m],
  ),
  sampleMarker(
    'mikrotik-routeros/queue-path',
    vendorId,
    21,
    ['mikrotik-routeros/queue-path', /^\/queue\s+(simple|tree|type)/m],
  ),
  sampleMarker(
    'mikrotik-routeros/tool-path',
    vendorId,
    22,
    ['mikrotik-routeros/tool-path', /^\/tool\s+(bandwidth-server|netwatch|mac-server|e-mail|graphing)/m],
  ),
  sampleMarker('mikrotik-routeros/capsman-path', vendorId, 23, ['mikrotik-routeros/capsman-path', /^\/caps-man\s/m]),
  sampleMarker(
    'mikrotik-routeros/find-expression',
    vendorId,
    24,
    ['mikrotik-routeros/find-expression', /\[\s*find\s+[a-z-]+=["']?[^\]]+["']?\s*\]/m],
  ),
  {
    id: 'mikrotik-routeros/path-and-properties',
    vendorId,
    weight: compatibilityWeight(25),
    matches({ sample }, witness) {
      if (!addProperties.test(sample) || !slashPath.test(sample)) return false;
      /* @capture */ if (witness) {
        matchesPattern(sample, addProperties, 'add-properties', witness);
        matchesPattern(sample, slashPath, 'slash-path', witness);
      }
      return true;
    },
  },
  sampleMarker(
    'mikrotik-routeros/snmp-or-certificate',
    vendorId,
    26,
    ['snmp', /^\/snmp\s*$/m],
    ['certificate', /^\/certificate\s*$/m],
  ),
  sampleMarker('mikrotik-routeros/ppp-path', vendorId, 27, ['mikrotik-routeros/ppp-path', /^\/ppp\s+(profile|secret|aaa)/m]),
  sampleMarker(
    'mikrotik-routeros/system-path',
    vendorId,
    28,
    ['mikrotik-routeros/system-path', /^\/system\s+(logging|ntp|scheduler|script|clock)/m],
  ),
];
