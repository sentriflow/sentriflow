import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import type { LineTable } from './lines';
import { isValidIPv4 } from '../ip/extractor';

/** Complete ArubaOS global settings for rule placement only. */
export function wlcBoundary(id: string): boolean {
  if (/^snmp-server (?:enable trap|trap (?:wlsxAPDeauthContainment|coldStart|authenticationFailure))$/i.test(id)) return true;
  if (/^vlan-name [a-z0-9][a-z0-9_.-]*$/i.test(id)) return true;
  if (/^snmp-server community "[a-z0-9]+"$/i.test(id)) return true;
  const host = /^snmp-server host ([0-9.]+) version (?:1|2c) [a-z0-9]+ udp-port 162$/i.exec(id);
  if (host?.[1]) return isValidIPv4(host[1]);
  const vlan = /^controller-ip vlan ([1-9]\d{0,3})$/i.exec(id);
  return !!vlan?.[1] && Number(vlan[1]) <= 4094;
}

/** A global rate declaration includes the unit. Firewall references omit it. */
export const wlcContract = {
  test(id: string): boolean {
    const rate = /^cp-bandwidth-contract [a-z0-9][a-z0-9_-]* pps ([1-9]\d{0,5})$/i.exec(id);
    return !!rate && Number(rate[1]) <= 256000;
  },
};

/** Only complete, single-line Aruba settings can establish rule placement. */
export function arubaBoundary(vendor: string, id: string): boolean {
  if (vendor === 'aruba-aoscx') {
    const guard = /^spanning-tree bpdu-guard timeout ([1-9]\d{0,4})$/i.exec(id);
    return guard ? Number(guard[1]) <= 65535 :
      /^(?:(?:ssh server|snmp-server) vrf [a-z0-9][a-z0-9_.-]*|spanning-tree mode rpvst)$/i.test(id);
  }
  if (vendor !== 'aruba-aosswitch') return false;
  const idle = /^console idle-timeout serial-usb (0|[1-9]\d{0,3})$/i.exec(id);
  return idle ? Number(idle[1]) <= 7200 : /^logging command$/i.test(id);
}

// Empty profiles are still blocks. Only an explicit separator and a complete
// peer declaration can establish that the next statement is outside them.
const profileStart = /^(?:aaa authentication via global-config|(?:aaa authentication via web-auth|ids dos-profile|rf ht-radio-profile|wlan (?:ht-ssid-profile|ssid-profile|virtual-ap)) "[a-z0-9_.-]+")$/i;
const namedPeer = /^(?:scheduler-profile|lc-cluster group-profile|(?:est|pan|mgmt-server|ids) profile|ap (?:authorization|provisioning)-profile|airslice-profile) "[a-z0-9_.-]+"$/i;
const radioPeer = /^(?:rf (?:dot11-60ghz-radio|spectrum|optimization|event-thresholds|am-scan)-profile|wlan (?:6ghz-rrm-ie|he-ssid|mu-edca-parameters|dot11k)-profile|wlan edca-parameters-profile (?:station|ap)) "[a-z0-9_.-]+"$/i;
const hotspotPeer = /^wlan hotspot (?:anqp-(?:venue-name|nwk-auth|roam-cons|nai-realm|3gpp-nwk|ip-addr-avail|domain-name)|h2qp-(?:operator-friendly-name|wan-metrics|conn-capability|op-cl|osu-prov-list)|advertisement|hs2)-profile "[a-z0-9_.-]+"$/i;
const globalPeer = /^(?:web-server profile|guest-access-email|aaa password-policy mgmt|control-plane-security|ids (?:management-profile|wms-general-profile|wms-local-system-profile|ap-rule-matching)|valid-network-oui-profile|activate|file syncing profile|papi-security|aruba-central|wlan sae-profile|ifmap cppm|pan-options|websocket clearpass|pan active-profile|rf arm-rf-domain-profile|ap spectrum local-override|ap-lacp-striping-ip|ap (?:general|deploy)-profile)$/i;
const uccPeer = /^ucc (?:skype4b|teams|webrtc|custom-sip|rtpa-config|jabber|sip|h323|vocera|sccp|noe|facetime|ich|session-idle-timeout|wificalling)$/i;

const apPeer = /^(?:dump-collection-profile|gps service-profile|ap (?:regulatory-domain-profile|wired-ap-profile|enet-link-profile|mesh-ht-ssid-profile|lldp med-network-policy-profile|mesh-cluster-profile|mesh-accesslist-profile|wifi-uplink-profile|multizone-profile|usb-acl-prof|wired-port-profile)) "[a-z0-9_.-]+"$/i;
const peers = [apPeer, namedPeer, radioPeer, hotspotPeer, globalPeer, uccPeer];

export function wlcProfiles(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  const lines = doc.lines();
  const present = (node: ConfigNode, at: number): boolean => {
    const raw = lines[at - table.first];
    return node.loc.startLine === at && table.statementAt(at) === node && !node.block &&
      node.lexicalScope === undefined && (raw === node.rawText || raw + '\r' === node.rawText);
  };
  let next: number | undefined;
  const roots = doc.topLevel();
  for (let i = 0; i < roots.length; i++) {
    const node = roots[i]!;
    const at = node.loc.startLine;
    const adjacent = at === next;
    next = undefined;
    if (node.indent || node.placedBy || !present(node, at)) continue;
    // A nested controller or AAA reference can split a profile into roots.
    // Verify both physical body lines without promoting either reference.
    const flow = /^openflow-profile$/i.test(node.id) && adjacent;
    const wired = (!adjacent || roots[i + 1]?.indent) && /^ap wired-port-profile "[a-z0-9_.-]+"$/i.test(node.id) && node.children.length === 1 &&
      lines[at - table.first - 1] === '!' && table.kind(at - 1) === 'comment';
    if (node.type === 'command' && (flow || wired)) {
      const first = flow ? roots[i + 1] : node.children[0];
      const last = roots[i + (flow ? 2 : 1)];
      if (!first || !last || !first.indent || first.indent !== last.indent ||
          first.children.length || last.children.length || !present(first, at + 1) || !present(last, at + 2) ||
          lines[at + 3 - table.first] !== '!' || table.kind(at + 3) !== 'comment') continue;
      if (flow) {
        const range = /^bind-vlan ([1-9]\d{0,3})-([1-9]\d{0,3})$/i.exec(last.id);
        if (node.children.length || !/^controller-ip "[a-z0-9_.-]+" (?:6633|6653)$/i.test(first.id) ||
            !range || Number(range[1]) > Number(range[2]) || Number(range[2]) > 4094) continue;
        confirmed.add(node);
      } else if (!/^wired-ap-profile "[a-z0-9_.-]+"$/i.test(first.id) ||
                 !/^aaa-profile "[a-z0-9_.-]+"$/i.test(last.id)) continue;
      i += flow ? 2 : 1;
      next = at + 4;
      continue;
    }
    if (node.type === 'section') {
      if (node.blockDepth !== 0 || node.children.length || !profileStart.test(node.id)) continue;
    } else if (!adjacent || node.type !== 'command' ||
        !peers.some(pattern => pattern.test(node.id))) continue;

    const end = at + 1 + node.children.length;
    if (lines[end - table.first] !== '!' || table.kind(end) !== 'comment' || !node.children.every((child, i) =>
      child.indent > 0 && !child.children.length && present(child, at + i + 1))) continue;
    if (node.type === 'command') confirmed.add(node);
    next = end + 1;
    while (lines[next - table.first] === '!') next++;
  }
}
