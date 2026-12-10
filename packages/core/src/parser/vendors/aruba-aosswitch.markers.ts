import { compatibilityWeight, sampleMarker, type DetectionMarker } from './detectionMarker';

const vendorId = 'aruba-aosswitch';
const vlanWithMembers = /^vlan\s+\d+[\s\S]*?^\s+(tagged|untagged)\s+[\dA-Za-z][\d,-]*/m;
const vlanCommand = /^vlan\s+\d+/;

function editorPartLength(match: RegExpExecArray): string {
  const second = match[0].slice(1).trimStart().charAt(1);
  return second >= 'A' && second <= 'Z' ? 'two-letter-part' : 'one-letter-part';
}

export const arubaAosSwitchMarkers: readonly DetectionMarker[] = [
  sampleMarker('aruba-aosswitch/configuration-editor', vendorId, 74, [
    editorPartLength, /^;\s*[A-Z]{1,2}\d+[A-Z0-9]*\s+Configuration\s+Editor/m,
  ]),
  {
    id: 'aruba-aosswitch/vlan-with-members',
    vendorId,
    weight: compatibilityWeight(75),
    matches({ sample }, witness) {
      /* @ordinary-return */ if (!witness) return vlanWithMembers.test(sample);
      const match = vlanWithMembers.exec(sample);
      if (!match) return false;

      const text = match[0];
      const header = vlanCommand.exec(text)?.[0];
      const member = match[1];
      if (header && member) {
        // The accepted match ends with the member list. Its port token
        // cannot contain another occurrence of the captured member keyword.
        const memberStart = text.lastIndexOf(member);
        witness('vlan', 'sample', match.index, match.index + header.length);
        witness(member + '-member', 'sample', match.index + memberStart, match.index + text.length);
      }
      return true;
    },
  },
  sampleMarker('aruba-aosswitch/indented-vlan-members', vendorId, 76, [
    (match) => match[1] + '-only', /^\s+(tagged|untagged)\s+[\dA-Za-z,-]+\s*$/m,
  ]),
  sampleMarker('aruba-aosswitch/hostname-prefix', vendorId, 77, [
    (match) => match[1] === 'ProCurve' ? 'procurve' : 'aruba', /^hostname\s+["']?(ProCurve|Aruba)/m,
  ]),
  sampleMarker('aruba-aosswitch/trunk-ports', vendorId, 78, [
    'aruba-aosswitch/trunk-ports', /^trunk\s+[\dA-Za-z][\d,-]+\s+\w+/m,
  ]),
  sampleMarker('aruba-aosswitch/timesync-sntp', vendorId, 79, ['aruba-aosswitch/timesync-sntp', /^timesync\s+sntp/m]),
];
