/**
 * Current-source witnesses for the ordered detector at 8a96d2ce.
 *
 * Array order is the one-based source rank in matchVendorPatterns. Audited
 * decision IDs describe the source, and the public API tests assert only the
 * result tuple. A later internal row harness can use these same witnesses.
 */

const vendorNames = {
  'arista-eos': 'Arista EOS',
  'aruba-aoscx': 'Aruba AOS-CX',
  'aruba-aosswitch': 'Aruba AOS-Switch (ProVision)',
  'aruba-wlc': 'Aruba ArubaOS WLC',
  'cisco-ios': 'Cisco IOS/IOS-XE',
  'cisco-nxos': 'Cisco NX-OS',
  'cumulus-linux': 'NVIDIA Cumulus Linux',
  'extreme-exos': 'Extreme Networks EXOS',
  'extreme-voss': 'Extreme Networks VOSS',
  'fortinet-fortigate': 'Fortinet FortiGate (FortiOS)',
  'huawei-vrp': 'Huawei VRP',
  'juniper-junos': 'Juniper JunOS',
  'mikrotik-routeros': 'MikroTik RouterOS',
  'nokia-sros': 'Nokia SR OS',
  'paloalto-panos': 'Palo Alto PAN-OS',
  vyos: 'VyOS/EdgeOS',
} as const;

type VendorId = keyof typeof vendorNames;

export interface DetectionTuple {
  vendor: VendorId | null;
  confidence: 'high' | 'low' | 'none';
  reason: string;
  fallbackVendor: VendorId;
}

export const high = (vendor: VendorId): DetectionTuple => ({
  vendor,
  confidence: 'high',
  reason: vendor === 'cisco-ios' ? 'Matched Cisco IOS syntax patterns' : `Matched ${vendorNames[vendor]} syntax patterns`,
  fallbackVendor: vendor,
});

export const sharedJunos: DetectionTuple = {
  vendor: 'juniper-junos',
  confidence: 'low',
  reason: 'Set-form statements that both JunOS and VyOS/EdgeOS write, with no marker for either; assuming JunOS, but it may be VyOS',
  fallbackVendor: 'juniper-junos',
};

export const weakIos: DetectionTuple = {
  vendor: 'cisco-ios',
  confidence: 'low',
  reason: 'Only generic IOS-like commands found; vendor may be wrong',
  fallbackVendor: 'cisco-ios',
};

export const unidentified: DetectionTuple = {
  vendor: null,
  confidence: 'none',
  reason: 'No vendor-specific syntax recognised',
  fallbackVendor: 'cisco-ios',
};

export const unknownXml: DetectionTuple = {
  ...unidentified,
  reason: 'XML configuration not recognised; only PAN-OS XML is supported',
};

export const unsupported = (name: string, fallbackVendor: VendorId = 'cisco-ios'): DetectionTuple => ({
  vendor: null,
  confidence: 'none',
  reason: `Looks like ${name}, which is not yet supported`,
  fallbackVendor,
});

interface Example {
  name: string;
  text: string;
  /** Constituent IDs for this row, including when an earlier row wins. */
  markers?: readonly string[];
  /** Earlier source decision when this example deliberately exercises overlap. */
  firstDecision?: string;
  expected?: DetectionTuple;
}

interface DecisionWitness {
  name: string;
  text: string;
  firstDecision: string;
  markers: readonly string[];
  expected: DetectionTuple;
}

type DecisionInput = readonly [name: string, ...examples: (string | Example)[]];

interface Decision {
  id: string;
  /** Null when this stage chooses dynamically or can terminate without a vendor. */
  vendor: VendorId | null;
  witnesses: readonly DecisionWitness[];
}

function decision(id: string, vendor: VendorId | null, expected: DetectionTuple, examples: readonly (string | Example)[]): Decision {
  const witnesses = examples.map((entry): DecisionWitness => {
    const example = typeof entry === 'string' ? { name: id, text: entry } : entry;
    return {
      name: example.name,
      text: example.text,
      firstDecision: example.firstDecision ?? id,
      markers: example.markers ?? [id],
      expected: example.expected ?? expected,
    };
  });
  return { id, vendor, witnesses };
}

function markers(vendor: VendorId, inputs: readonly DecisionInput[]): Decision[] {
  return inputs.map(([name, ...examples]) => decision(`${vendor}/${name}`, vendor, high(vendor), examples));
}

const clause = (name: string, text: string, markers: readonly string[] = [name]): Example => ({ name, text, markers });

const leadingJunosSet = 'set system host-name example\n'.repeat(100);
const farSet = 'set load-balancing wan rule 1 description example\n'.repeat(60);

const orderedDecisions: readonly Decision[] = [
  decision('xml-terminal', null, high('paloalto-panos'), [
    clause('config-version-attribute', '<config detail-version="10.0"></config>\n', ['xml-root', 'xml-following-markup', 'config-version-attribute']),
    clause('own-device-entry', '<config><entry name="localhost.localdomain"/></config>\n', ['xml-root', 'xml-following-markup', 'own-device-entry']),
    clause('device-config-element', '<deviceconfig><system/></deviceconfig>\n', ['xml-root', 'xml-following-markup', 'xml-closing-marker', 'device-config-element']),
    {
      ...clause('unknown-xml-does-not-use-cli-markers', '<?xml version="1.0"?>\n<sample>\nnet add interface swp1\n</sample>\n', ['xml-prolog']),
      expected: unknownXml,
    },
  ]),
  ...markers('nokia-sros', [
    ['full-context-or-timos',
      clause('full-context-path', ' /configure system name "example"\n'),
      clause('timos-header', '# TiMOS-B-23.10.R1\n'),
    ],
  ]),
  ...markers('vyos', [
    ['version-footer',
      clause('vyos-footer', `system {\n host-name example;\n}\n# ${'padding'.repeat(650)}\n// vyos-config-version: "example"\n`),
      clause('vyatta-footer', 'system {\n host-name example;\n}\n/* === vyatta-config-version: "example" */\n'),
    ],
  ]),
  ...markers('nokia-sros', [
    ['md-cli-structure',
      clause('configure-brace', 'configure {\n}\n'),
      clause('configuration-format-header', '# Configuration format version 23.10.R1\n'),
      clause('admin-state', ' admin-state enable\n'),
      clause('router-brace', 'router "Base" {\n}\n'),
      clause('service-brace', 'service vpls "sample" {\n}\n'),
      clause('port-brace', 'port 1/1/1 {\n}\n'),
      clause('card-or-mda-brace', 'card 1 {\n}\n'),
      clause('sap-id', ' sap 1/1/1:10\n'),
      clause('quoted-key-brace', 'interface "system" {\n description "example"\n}\n'),
      { name: 'system-name', text: 'system {\n name "example"\n}\n', markers: ['system-brace', 'quoted-name'] },
    ],
  ]),
  ...markers('cumulus-linux', [
    ['nclu-command', clause('net-add-interface', 'net add interface swp1\n'), clause('net-del-interface', 'net del interface swp1\n')],
    ['nvue-command',
      clause('nv-set-interface', 'nv set interface swp1 link state up\n'),
      clause('nv-unset-interface', 'nv unset interface swp1 link state\n'),
    ],
    ['nvue-config-action', 'nv config diff\n'],
    ['swp-interface', clause('auto-swp', 'auto swp1\n'), clause('iface-swp', 'iface swp1 inet manual\n')],
    ['clag-peer',
      clause('clagd-setting', 'clagd-peer-ip 192.0.2.1\n'),
      {
        ...clause('net-add-clag-first-matches-nclu', 'net add clag peer sys-mac 02:00:00:00:00:01\n', ['net-add-clag-peer']),
        firstDecision: 'cumulus-linux/nclu-command',
      },
    ],
    ['bridge-vids-and-pvid',
      { name: 'both-bridge-settings', text: ' bridge-vids 10\n bridge-pvid 10\n', markers: ['bridge-vids', 'bridge-pvid'] },
    ],
    ['vlan-aware-bridge', ' bridge-vlan-aware yes\n'],
    ['peerlink-interface', clause('auto-peerlink', 'auto peerlink\n'), clause('iface-peerlink', 'iface peerlink inet manual\n')],
    ['clag-id', ' clag-id 1\n'],
    ['vlan-raw-device', ' vlan-raw-device swp1\n'],
    ['frr-config', clause('frr-version', 'frr version 9.1\n'), clause('integrated-vtysh', 'service integrated-vtysh-config\n')],
  ]),
  ...markers('mikrotik-routeros', [
    ['interface-path', '/interface ethernet\n'],
    ['ip-path', '/ip address\n'],
    ['system-identity', '/system identity\n'],
    ['routing-path', '/routing bgp\n'],
    ['user-path', clause('user-root', '/user\n'), clause('user-group', '/user group\n')],
    ['queue-path', '/queue simple\n'],
    ['tool-path', '/tool netwatch\n'],
    ['capsman-path', '/caps-man configuration\n'],
    ['find-expression', 'set [ find default-name=ether1 ] comment=example\n'],
    ['path-and-properties',
      { name: 'path-and-two-properties', text: '/system scheduler\nadd name=example interval=1d\n', markers: ['add-properties', 'slash-path'] },
    ],
    ['snmp-or-certificate', clause('snmp', '/snmp\n'), clause('certificate', '/certificate\n')],
    ['ppp-path', '/ppp profile\n'],
    ['system-path', '/system logging\n'],
  ]),
  ...markers('fortinet-fortigate', [
    ['system-block', 'config system interface\nend\n'],
    ['firewall-block', 'config firewall policy\nend\n'],
    ['vpn-block', 'config vpn ssl settings\nend\n'],
    ['router-block', 'config router ospf\nend\n'],
    ['inspection-block', 'config antivirus profile\nend\n'],
    ['user-block', 'config user group\nend\n'],
    ['log-block', 'config log syslogd setting\nend\n'],
    ['config-edit-next',
      { name: 'edit-next-body', text: 'config switch-controller managed-switch\n edit "example"\n next\nend\n', markers: ['config', 'edit', 'next'] },
    ],
    ['config-set-end',
      { name: 'set-end-body', text: 'config switch-controller global\n set vlan-all-mode all\nend\n', markers: ['config', 'set', 'end'] },
    ],
  ]),
  ...markers('paloalto-panos', [
    ['top-level-block', 'deviceconfig {\n}\n'],
    ['network-contents',
      { name: 'network-ethernet-body', text: 'network {\n interface {\n  ethernet1/1 {\n  }\n }\n}\n', markers: ['network', 'ethernet-interface'] },
    ],
    ['set-device-path', 'set deviceconfig system hostname example\n'],
    ['set-service-object', 'set service gui protocol tcp port 8443\n'],
    ['set-management-path', 'set mgt-config users example permissions role-based superuser yes\n'],
    ['security-or-nat-rules',
      clause('security-rules', 'security {\n rules {\n }\n}\n', ['security-block', 'rules-block']),
      clause('nat-rules', 'nat {\n rules {\n }\n}\n', ['nat-block', 'rules-block']),
    ],
    ['profile-contents', clause('spyware-profile', 'profiles {\n spyware {\n }\n}\n', ['profiles-block', 'spyware'])],
    ['global-protect', 'global-protect {\n}\n'],
    ['panorama-block', 'device-group {\n}\n'],
  ]),
  ...markers('vyos', [
    ['set-specific',
      clause('interfaces-ethernet-or-service-ssh', 'set interfaces ethernet eth0 address dhcp\n'),
      clause('firewall-settings', 'set firewall all-ping enable\n'),
      clause('service-options', 'set service gui https-port 443\n'),
      clause('interface-family', 'set interfaces loopback lo\n'),
      clause('system-options', 'set system offload hwnat enable\n'),
      clause('routing-policy', 'set protocols bgp system-as 64512\n'),
      clause('virtual-interface', 'set interfaces bridge br0 address 192.0.2.1/24\n'),
    ],
    ['service-contents', clause('ssh-service', 'service {\n ssh {\n }\n}\n', ['service-block', 'ssh'])],
    ['nat-rule', clause('source-rule', 'nat {\n source {\n  rule 10 {\n  }\n }\n}\n', ['nat-block', 'source-block', 'numbered-rule'])],
    ['ethernet-block', clause('ethernet-interface', 'interfaces {\n ethernet eth0 {\n }\n}\n', ['interfaces-block', 'ethernet-subblock'])],
    ['firewall-contents',
      clause('firewall-rule', 'firewall {\n name sample {\n  rule 10 {\n  }\n }\n}\n', ['firewall-block', 'name-block', 'numbered-rule']),
      clause('address-group', 'firewall {\n address-group sample {\n }\n}\n', ['firewall-block', 'address-group-block']),
    ],
    ['ha-vrrp', clause('vrrp-under-ha', 'high-availability {\n vrrp {\n }\n}\n', ['high-availability-block', 'vrrp-block'])],
    ['vpn-ipsec',
      clause('vpn-site-to-site', 'vpn {\n ipsec {\n  site-to-site {\n  }\n }\n}\n', ['vpn-block', 'ipsec-block', 'site-to-site']),
    ],
    ['static-route-block',
      clause('protocols-static-route', 'protocols {\n static {\n  route 192.0.2.0/24 {\n  }\n }\n}\n', ['protocols-block', 'static-block', 'route-block']),
    ],
    ['brace-export-comment', clause('comment-and-interfaces', '/* sample comment */\ninterfaces {\n}\n', ['export-comment', 'interfaces-block'])],
    ['brace-leaf-without-semicolon',
      clause('system-and-leaf', 'system {\n host-name example\n}\n', ['system-block', 'leaf-statement']),
    ],
  ]),
  ...markers('juniper-junos', [
    ['hierarchical-block', 'system {\n host-name example;\n}\n'],
    ['set-specific',
      clause('version', 'set version 23.4R1\n'),
      clause('top-level-stanza', 'set routing-options autonomous-system 64512\n'),
      clause('system-option', 'set system services ssh\n'),
      clause('firewall-option', 'set firewall family inet filter sample term allow then accept\n'),
      clause('interface-name', 'set interfaces ge-0/0/0 description example\n'),
      clause('routing-protocol', 'set protocols ospf3 area 0 interface ge-0/0/0.0\n'),
    ],
  ]),
  decision('shared-junos-vyos-set', null, sharedJunos, [
    clause('shared-system', 'set system host-name example\nset system name-server 192.0.2.53\n'),
    clause('shared-firewall', 'set firewall sample description example\n'),
    {
      ...clause('tail-vyos-before-junos', `${leadingJunosSet}set interfaces ethernet eth0 address dhcp\nset version 23.4R1\n`, ['shared-system', 'vyos-ethernet-interface']),
      expected: high('vyos'),
    },
    {
      ...clause('tail-junos-before-vyos', `${leadingJunosSet}set version 23.4R1\nset interfaces ethernet eth0 address dhcp\n`, ['shared-system', 'junos-set-version']),
      expected: high('juniper-junos'),
    },
  ]),
  ...markers('juniper-junos', [
    ['interface-block', 'ge-0/0/0 {\n description sample;\n}\n'],
    ['version', 'version 23.4R1;\n'],
  ]),
  ...markers('aruba-wlc', [
    ['wlan-profile', 'wlan ssid-profile "example"\n'],
    ['ap-group', 'ap-group "example"\n'],
    ['radius-server-name', 'aaa authentication-server radius "example"\n'],
    ['rf-profile', 'rf arm-profile "example"\n'],
    ['aaa-profile', 'aaa profile "example"\n'],
    ['netservice', 'netservice example tcp 80\n'],
    ['controller-version', clause('6-series', 'version 6.5\n'), clause('8-series', 'version 8.10\n')],
  ]),
  ...markers('aruba-aoscx', [
    ['version-header', '!Version ArubaOS-CX JL000A\n'],
    ['interface-slot-port', 'interface 1/1/1\n'],
    ['interface-vlan', ' vlan access 10\n'],
    ['lag-interface', 'interface lag 1\n'],
    ['vsx-or-sync', clause('vsx', 'vsx\n'), clause('vsx-sync', 'vsx-sync aaa\n')],
  ]),
  ...markers('aruba-aosswitch', [
    ['configuration-editor',
      clause('one-letter-part', '; J9729A Configuration Editor\n'),
      clause('two-letter-part', '; JL322A Configuration Editor\n'),
    ],
    ['vlan-with-members', { name: 'vlan-with-tagged-port', text: 'vlan 10\n tagged 1\n exit\n', markers: ['vlan', 'tagged-member'] }],
    ['indented-vlan-members', clause('tagged-only', ' tagged 1-2\n'), clause('untagged-only', ' untagged 3-4\n')],
    ['hostname-prefix', clause('procurve', 'hostname "ProCurve-example"\n'), clause('aruba', 'hostname "Aruba-example"\n')],
    ['trunk-ports', 'trunk 1-2 trk1 lacp\n'],
    ['timesync-sntp', 'timesync sntp\n'],
  ]),
  ...markers('cisco-nxos', [
    ['feature', 'feature ospf\n'],
    ['vdc', 'vdc example id 2\n'],
    ['install-feature-set', 'install feature-set fabricpath\n'],
    ['vrf-context', 'vrf context example\n'],
    ['vpc-domain', 'vpc domain 1\n'],
    ['shared-statements',
      clause('version-parentheses', 'version 10.4(5)\n'),
      clause('switchname', 'switchname example\n'),
      clause('copp-profile', 'copp profile strict\n'),
      clause('nxapi-http', 'nxapi http port 8080\n'),
      clause('userpassphrase', 'userpassphrase min-length 12\n'),
      clause('password-strength-check', 'password strength-check\n'),
    ],
  ]),
  ...markers('arista-eos', [
    ['mlag-config', 'mlag configuration\n'],
    ['management-api', 'management api http-commands\n'],
    ['daemon', 'daemon example\n'],
    ['event-handler', 'event-handler example\n'],
    ['cvx', clause('cvx-root', 'cvx\n'), clause('management-cvx', 'management cvx\n')],
    ['vrf-instance', 'vrf instance example\n'],
    ['vxlan-interface', 'interface Vxlan1\n'],
    ['vxlan-properties', ' vxlan vni 10\n'],
    ['peer-filter', 'peer-filter example\n'],
    ['tap-aggregation', 'tap aggregation\n'],
    ['queue-monitor', 'queue-monitor length\n'],
    ['traffic-policy', 'traffic-policy example\n'],
    ['hardware-counter', 'hardware counter feature acl\n'],
    ['platform-statements',
      clause('management-interface', 'interface Management1\n'),
      clause('ethernet-interface', 'interface Ethernet1\n'),
      clause('network-role', 'username example role network-operator\n'),
      clause('virtual-router-mac', 'ip virtual-router mac-address 02:00:00:00:00:01\n'),
      clause('qsfp-mode', 'transceiver qsfp default-mode 4x10G\n'),
      clause('no-aaa-root', 'no aaa root\n'),
      clause('device-header', '! device: example (DCS, EOS-4.30.0)\n'),
    ],
    ['arista-model', 'Arista DCS-7050SX\n'],
    ['software-image-version', '! Software image version: 4.30.0\n'],
  ]),
  ...markers('extreme-exos', [
    ['create-vlan', 'create vlan sample tag 10\n'],
    ['configure-vlan', 'configure vlan sample add ports 1 tagged\n'],
    ['snmp-sysname', 'configure snmp sysname example\n'],
    ['enable-sharing', 'enable sharing 1:1 grouping 1:1,1:2 lacp\n'],
    ['create-eaps', 'create eaps sample\n'],
    ['configure-sntp', 'configure sntp-client primary server 192.0.2.1\n'],
    ['enable-sntp', 'enable sntp-client\n'],
    ['configure-port', 'configure ports 1:1 display-string example\n'],
    ['enable-jumbo', 'enable jumbo-frame ports 1\n'],
    ['configure-ip-mtu', 'configure ip-mtu 9000 vlan sample\n'],
    ['virtual-router', clause('create-vr', 'create vr sample\n'), clause('configure-vr', 'configure vr sample add ports 1\n')],
    ['mlag-peer',
      clause('create-peer', 'create mlag peer sample\n'),
      clause('configure-peer', 'configure mlag peer sample ipaddress 192.0.2.1\n'),
    ],
    ['stacking',
      clause('enable-stacking', 'enable stacking\n'),
      clause('stacking-node-address', 'configure stacking node-address 02:00:00:00:00:01 slot-number 1\n'),
    ],
    ['elrp-client', 'enable elrp-client\n'],
    ['default-vlan', 'configure vlan Default delete ports 1\n'],
  ]),
  ...markers('extreme-voss', [
    ['vlan-create', 'vlan create 10 type port-mstprstp\n'],
    ['vlan-members', 'vlan members 10 1/1\n'],
    ['vlan-i-sid', 'vlan i-sid 10 10010\n'],
    ['router-isis-spbm', { name: 'router-isis-body', text: 'router isis\n spbm 1\n', markers: ['router-isis', 'spbm'] }],
    ['spbm-settings', 'spbm 1 b-vid 4051-4052\n'],
    ['i-sid-vlan', 'i-sid 10010 vlan 10\n'],
    ['gigabit-ethernet-interface', 'interface GigabitEthernet 1/1\n'],
    ['mlt-interface', 'interface mlt 1\n'],
    ['mlt-setting', 'mlt 1 enable\n'],
    ['lacp-setting', 'lacp enable\n'],
    ['dvr-setting', 'dvr leaf\n'],
    ['cfm-setting', 'cfm spbm level 4\n'],
    ['snmp-server-name', 'snmp-server name "example"\n'],
    ['boot-config-flags', 'boot config flags spbm-config-mode\n'],
    ['sys-name', 'sys name "example"\n'],
  ]),
  ...markers('nokia-sros', [
    ['configure-router', { name: 'classic-configure-router', text: 'configure\n router "Base"\n', markers: ['configure', 'router'] }],
    ['port-admin-state',
      clause('classic-port-inline-comment', 'port 1/1/1\n admin-state enable # example\n', ['port-id', 'admin-state']),
      {
        ...clause('bare-admin-state-first-matches-md-cli', 'port 1/1/1\n admin-state enable\n', ['port-id', 'admin-state']),
        firstDecision: 'nokia-sros/md-cli-structure',
      },
    ],
    ['router-interface', clause('named-router-with-interface', ' router "Base"\n  interface "example"\n', ['named-router', 'quoted-interface'])],
    ['system-name', clause('system-with-name', ' system\n  name "example"\n', ['system', 'quoted-name'])],
    ['named-service', ' vpls 10 name "example"\n'],
    ['sap-port',
      clause('classified-classic-sap', ' sap 1/1/1:10\n description example;\n', ['sap-port-and-vlan']),
      { ...clause('bare-sap-first-matches-md-cli', ' sap 1/1/1:10\n', ['sap-port-and-vlan']), firstDecision: 'nokia-sros/md-cli-structure' },
    ],
    ['quoted-lsp', ' lsp "example"\n'],
    ['echo', 'echo "example"\n'],
    ['classic-admin-state',
      clause('inline-comment', ' admin-state disable # example\n', ['admin-state-disable']),
      {
        ...clause('bare-admin-state-first-matches-md-cli', ' admin-state disable\n', ['admin-state-disable']),
        firstDecision: 'nokia-sros/md-cli-structure',
      },
    ],
    ['policy-statement', clause('policy-options-with-statement', 'policy-options\n policy-statement "example"\n', ['policy-options', 'quoted-policy-statement'])],
    ['ip-filter', clause('numbered-ip-filter', 'filter\n ip-filter 10\n', ['filter', 'ip-filter-id'])],
    ['exit-all', 'exit all\n'],
    ['card-mda', clause('card-with-mda', 'card 1\n mda 1\n', ['card-id', 'mda-id'])],
    ['log-settings', clause('log-with-id', 'log\n log-id 10\n', ['log', 'log-id'])],
    ['bgp-group', clause('bgp-with-group', ' bgp\n  group "example"\n', ['bgp', 'quoted-group'])],
  ]),
  ...markers('huawei-vrp', [
    ['sysname', 'sysname example\n'],
    ['vendor-header', '# Huawei sample\n'],
    ['gigabit-ethernet-interface', 'interface GigabitEthernet 1/0/1\n'],
    ['high-speed-interface', 'interface Eth-Trunk1\n'],
    ['vlanif-interface', 'interface Vlanif10\n'],
    ['undo-settings', ' undo info-center enable\n'],
    ['routing-process', clause('ospf', 'ospf 1\n'), clause('bgp', 'bgp 64512\n')],
    ['isis', 'isis 1\n'],
    ['aaa-block', { name: 'aaa-with-scheme', text: 'aaa\n authentication-scheme default\n', markers: ['aaa', 'authentication-scheme'] }],
    ['user-interface', 'user-interface vty 0 4\n'],
    ['local-user', 'local-user example privilege level 1\n'],
    ['vpn-instance', 'ip vpn-instance example\n'],
    ['hwtacacs', 'hwtacacs-server template sample\n'],
    ['info-center', 'info-center enable\n'],
    ['qos-profile', clause('drop-profile', 'drop-profile sample\n'), clause('queue-profile', 'qos queue-profile sample\n')],
    ['port-link-type', ' port link-type trunk\n'],
    ['port-access-vlan', ' port default vlan 10\n'],
    ['port-trunk-vlans', ' port trunk allow-pass vlan 10\n'],
    ['display-header', '# display current-configuration\n'],
    ['return', 'return\n'],
  ]),
];

export const rankedDecisions = orderedDecisions.map((row, index) => ({ ...row, rank: index + 1 }));

/** Decisions outside the 166 ordered top-level branches. */
export const outerDecisions: readonly Decision[] = [
  decision('unshared-set-tail', null, high('vyos'), [
    clause('vyos-beyond-sample', `${farSet}set interfaces ethernet eth0 address dhcp\n`, ['sample-set-statement', 'vyos-ethernet-interface']),
    {
      ...clause('junos-beyond-sample', `${farSet}set version 23.4R1\n`, ['sample-set-statement', 'junos-set-version']),
      expected: high('juniper-junos'),
    },
    // The tail resolver is entered and finds no marker. The final tuple is the no-marker tuple.
    { ...clause('no-tail-marker', farSet, ['sample-set-statement']), expected: unidentified },
  ]),
  decision('unsupported-cisco-asa', null, unsupported('Cisco ASA'), [
    'ASA Version 9.16\nhostname example\n',
  ]),
  decision('unsupported-junos-xml', null, unsupported('Juniper JunOS XML'), [
    clause('configuration-root', '<configuration><system/></configuration>\n'),
  ]),
  decision('unsupported-cisco-iosxr', null, unsupported('Cisco IOS-XR'), [
    '!! IOS XR Configuration\nhostname example\n',
  ]),
  decision('unsupported-dell-os9', null, unsupported('Dell EMC Networking OS9'), [
    clause('boot-system', 'boot system stack-unit all primary system: A:\n'),
    clause('stack-unit', 'stack-unit 1 provision S4048-ON\n'),
    clause('fortygige-interface', 'interface fortyGigE 1/49\n'),
  ]),
  decision('unsupported-nvue-yaml', null, unsupported('Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands")'), [
    '- set:\n    system:\n      hostname: example\n',
    '- header:\n    version: nvue_v1\n',
  ]),
  decision('strong-ios', 'cisco-ios', high('cisco-ios'), [
    clause('building-configuration', 'Building configuration...\n'),
    clause('current-configuration', 'Current configuration : 42 bytes\n'),
    clause('service-style', 'service timestamps log datetime msec\n'),
    clause('version', 'version 15.2\n'),
    clause('boot-start', 'boot-start-marker\n'),
    clause('license', 'license boot level network-advantage\n'),
    clause('numbered-line', 'line vty 0 4\n'),
    clause('ios-interface', 'interface GigabitEthernet0/1\n'),
    clause('numbered-router', 'router ospf 1\n'),
  ]),
  decision('weak-ios', 'cisco-ios', weakIos, [
    clause('hostname', 'hostname example\n'),
    clause('generic-interface', 'interface Ethernet1/0\n'),
    clause('ip-command', 'ip route 192.0.2.0 255.255.255.0 Null0\n'),
    clause('enable-command', 'enable secret example\n'),
    clause('port-setting', ' no shutdown\n'),
  ]),
  decision('no-marker', null, unidentified, ['an ordinary note\n']),
];
