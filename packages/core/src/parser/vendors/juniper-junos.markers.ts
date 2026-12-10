import { sampleMarker, type DetectionMarker } from './detectionMarker';
import { JUNOS_SET_MARKER } from './detectionSetForm';

const vendorId = 'juniper-junos';

function setConstituent(match: RegExpExecArray): string {
  switch (match[1]?.split(/\s+/, 1)[0]) {
    case 'version': return 'version';
    case 'system': return 'system-option';
    case 'firewall': return 'firewall-option';
    case 'interfaces': return 'interface-name';
    case 'protocols': return 'routing-protocol';
    default: return 'top-level-stanza';
  }
}

export const juniperJunosMarkers: readonly DetectionMarker[] = [
  sampleMarker('juniper-junos/hierarchical-block', vendorId, 57, [
    'juniper-junos/hierarchical-block',
    /^\s*(system|chassis|interfaces|protocols|policy-options|routing-options|routing-instances|security|firewall|class-of-service|vlans|bridge-domains)\s*\{/m,
  ]),
  sampleMarker('juniper-junos/set-specific', vendorId, 58, [setConstituent, JUNOS_SET_MARKER]),
  sampleMarker('juniper-junos/interface-block', vendorId, 60, [
    'juniper-junos/interface-block', /^\s*(ge|xe|et|ae|lo|irb|vlan|em|fxp)-[\d\/:.]+\s*\{/m,
  ]),
  sampleMarker('juniper-junos/version', vendorId, 61, ['juniper-junos/version', /^version\s+[\d.]+[A-Z]\d+/m]),
];
