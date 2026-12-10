/**
 * VyOS, Vyatta and EdgeOS set-form statements that JunOS does not have.
 * JunOS also writes `set system`, `set interfaces`, `set protocols` and
 * `set firewall` (`family`, `filter`, `policer`), so no marker is a bare
 * top-level word. An alphabetical EdgeOS `show configuration commands` export
 * starts with the firewall globals and groups. PAN-OS service
 * objects (`set service <name> protocol ...`) are excluded and also matched
 * earlier. Each pattern is anchored and has no nested quantifier (SEC-002).
 */
export const VYOS_SET_MARKERS: readonly RegExp[] = [
  /^set\s+(interfaces\s+ethernet|service\s+ssh(?!\s+(protocol|description|tag)\s)|nat\s+(source|destination|static)|nat66\s+(source|destination)|firewall\s+name|high-availability|vpn\s+ipsec|traffic-policy|container\s+name|port-forward)\s+/m,
  /^set\s+firewall\s+(all-ping|broadcast-ping|global-options|group|ip-src-route|ipv6-name|ipv6-receive-redirects|ipv6-src-route|log-martians|modify|receive-redirects|send-redirects|source-validation|syn-cookies|twa-hazards-protection|zone|options\s+mss-clamp|(ipv4|ipv6)\s+(forward|input|output|prerouting|name))\s/m,
  /^set\s+service\s+((gui|ubnt-discover|unms|snmp|dhcp-server|dhcpv6-server|dhcp-relay|dhcpv6-relay|dns|lldp|ntp|https|mdns|upnp|router-advert|console-server|conntrack-sync|webproxy|tftp-server|pppoe-server|broadcast-relay|telnet)\s+(?!(protocol|description|tag)\s)|nat\s+rule\s)/m,
  /^set\s+interfaces\s+(switch\s+switch\d|(loopback|dummy|tunnel|vti|openvpn|pppoe|pseudo-ethernet|vxlan|l2tpv3|wirelessmodem|macsec|geneve|sstpc|virtual-ethernet|ipv6-tunnel)\s)/m,
  /^set\s+system\s+(offload|analytics-handler|crash-handler|traffic-analysis|config-management|syslog\s+global|login\s+user\s+\S+\s+authentication\s+plaintext-password)\s/m,
  // Routing (JunOS uses routing-options and policy-options)
  /^set\s+(protocols\s+static\s+route6?|protocols\s+bgp\s+system-as|policy\s+(route-map|prefix-list6?|access-list6?|as-path-list|community-list|large-community-list))\s+/m,
  /^set\s+interfaces\s+(bonding\s+bond\d+|bridge\s+br\d+|wireguard\s+wg\d+)/m,
];

/**
 * JunOS set-form statements that VyOS and EdgeOS do not have: the version,
 * JunOS-only top-level stanzas, JunOS interface names (`ge-0/0/0`, `ae0`,
 * `lo0`, `irb`), and JunOS-only `system`, `firewall` and `protocols`
 * statements. `set snmp` is left out: Check Point Gaia writes it.
 * Anchored, no nested quantifier (SEC-002).
 */
export const JUNOS_SET_MARKER =
  /^set\s+(version\s|(access|access-profile|accounting-options|applications|apply-groups|bridge-domains|chassis|class-of-service|dynamic-profiles|ethernet-switching-options|event-options|forwarding-options|groups|logical-systems|multi-chassis|multicast-snooping-options|poe|policy-options|routing-instances|routing-options|security|services|switch-options|virtual-chassis|virtual-network-functions|vlans|vmhost)\s|system\s+(root-authentication|services|extensions|management-instance)\s|firewall\s+(family|filter|policer|interface-set|three-color-policer|hierarchical-policer|load-balance-group|atm-policer)\s|interfaces\s+((ge|xe|et|fe|mge|sxe|xt|lt|gr|ip|ae)-\d|(ae|lo|fxp|em|me|reth|st|eth|re|fti|demux|pp|vme|bme|jsrv)\d|(irb|vlan|dsc|interface-range)[\s.])|protocols\s+(bgp\s+group|ospf3|evpn|igmp-snooping|lldp|lldp-med|rstp|vstp|mstp|dot1x|rsvp|ldp|l2circuit|router-advertisement|layer2-control|oam)\s)/m;

/**
 * Top-level set statements JunOS and VyOS share (with the JunOS-only words
 * that used to be read the same way). Text with these and no marker for
 * either vendor is JunOS, as before.
 */
export const SHARED_SET_STATEMENT =
  /^set\s+(system|chassis|interfaces|protocols|policy-options|routing-options|routing-instances|security|firewall)/m;

/** Characters of a set-form text that {@link matchSetFormVendor} reads */
export const SET_FORM_SCAN = 1024 * 1024;

/** Characters of each `set` line that {@link matchSetFormVendor} tests */
export const SET_FORM_LINE = 256;

/**
 * VyOS or JunOS, from the first line in the first SET_FORM_SCAN characters
 * that a VyOS or JunOS set-form marker matches; null when none does. Only
 * lines starting with `set` are tested, and only their first SET_FORM_LINE
 * characters, so the work is linear in SET_FORM_SCAN (SEC-002). Used when the
 * detection sample has no marker: an alphabetical EdgeOS export can open
 * with a `set firewall` block longer than the sample.
 */
export function matchSetFormVendor(
  configText: string,
  onMatch?: (vendor: 'vyos' | 'juniper-junos', offset: number, line: string, pattern: RegExp) => void,
): 'vyos' | 'juniper-junos' | null {
  const text = configText.length > SET_FORM_SCAN ? configText.slice(0, SET_FORM_SCAN) : configText;
  const end = text.length;
  let offset = 0;
  while (offset < end) {
    const newline = text.indexOf('\n', offset);
    const lineEnd = newline === -1 || newline > end ? end : newline;
    if (text.startsWith('set', offset)) {
      const line = text.slice(offset, Math.min(lineEnd, offset + SET_FORM_LINE));
      const vyos = VYOS_SET_MARKERS.find((re) => re.test(line));
      if (vyos) {
        onMatch?.('vyos', offset, line, vyos);
        return 'vyos';
      }
      if (JUNOS_SET_MARKER.test(line)) {
        onMatch?.('juniper-junos', offset, line, JUNOS_SET_MARKER);
        return 'juniper-junos';
      }
    }
    if (newline === -1) break;
    offset = newline + 1;
  }
  return null;
}
