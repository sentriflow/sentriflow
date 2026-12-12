import { describe, expect, test } from 'bun:test';
import { sanitizeConfig } from '../src/sanitize';
import { KEPT_NAMES, isKeptName, looksLikeDomainName } from '../src/sanitize/names';
import {
  DEFAULT_ACCOUNTS,
  DEFAULT_HOSTNAMES,
  KEPT_COMMENT,
  KEPT_COMMUNITIES,
  NOT_A_SECRET,
  identityValues,
  isDefaultHostname,
  isKeptCommunity,
} from '../src/sanitize/statements';
import type { FoundValue } from '../src/sanitize/statements';
import { TOKEN_MIN_ENTROPY, TOKEN_MIN_LENGTH, isUnknownSecretToken } from '../src/sanitize/tokens';
import { tokenize } from '../src/engine/secrets/tokens';

interface Options {
  keepText?: boolean;
  comment?: boolean;
  parents?: readonly string[];
}

/** A whole-line comment in one of the supported CLIs (the parser decides this in Task 4). */
const commentish = (line: string): boolean => /^\s*(?:!|#|;|\/\/|\/\*)/.test(line);

const run = (vendorId: string | undefined, line: string, opts: Options = {}): FoundValue[] =>
  identityValues(line, vendorId, { keepText: false, comment: commentish(line), ...opts });

const found = (vendorId: string | undefined, line: string, opts: Options = {}): string[] =>
  run(vendorId, line, opts).map((v) => `${v.category}:${line.slice(v.start, v.end)}`);

type Case = readonly [vendorId: string, line: string, expected: readonly string[], opts?: Options];

// One case per cell of the D8 right column (block bodies are Task 4's), plus the rulings.
const D8: readonly Case[] = [
  // brief, verbatim
  ['vyos', 'set interfaces ethernet eth0 vif 2 pppoe 0 user-id user@isp.example', ['account:user@isp.example']],
  ['vyos', 'set service dns dynamic interface pppoe0 service custom-noip login ddns-user', ['account:ddns-user']],
  ['vyos', 'set service dns dynamic interface pppoe0 service custom-noip host-name home.corp.org', ['name:home.corp.org']],
  ['vyos', "set interfaces ethernet eth0 hw-id '00:1b:44:11:3a:b7'", ['mac:00:1b:44:11:3a:b7']],
  ['mikrotik-routeros', '/system identity set name=ag1.123site.nwk.nj', ['name:ag1.123site.nwk.nj']],
  ['mikrotik-routeros', '# serial number = C6CD0BF7A020', ['serial:C6CD0BF7A020']],
  ['cisco-ios', 'license udi pid CSR1000V sn 9ABCDEF1234', ['serial:9ABCDEF1234']],
  ['cisco-ios', 'snmp-server contact John Smith', ['text:John Smith']],
  ['cisco-ios', 'username arifogel privilege 15 password 0 x', ['account:arifogel']],
  ['cisco-ios', 'username admin privilege 15 secret 5 x', []], // default account kept
  ['arista-eos', '! device: leaf1a (vEOS, EOS-4.21.1.1F)', ['name:leaf1a']],
  ['juniper-junos', '## Last commit: 2024-12-06 11:41:05 UTC by jsmith', ['account:jsmith']],
  ['fortinet-fortigate', '#config-version=FGVMK6-6.4.4-FW-build1803-201209:opmode=1:vdom=0:user=jsmith', ['account:jsmith']],
  ['extreme-voss', 'snmp-server name "vsp-switch-01"', ['name:vsp-switch-01']],
  ['huawei-vrp', 'snmp-agent local-engineid 800007DB03000000000000', ['serial:800007DB03000000000000']],

  // arista-eos
  ['arista-eos', 'hostname dc1-leaf2a', ['name:dc1-leaf2a']],
  ['arista-eos', 'username netops privilege 15 role network-admin secret sha512 $6$abc', ['account:netops']],
  ['arista-eos', 'ip domain-name dc1.acme.net', ['name:dc1.acme.net']],
  ['arista-eos', 'ip virtual-router mac-address 00:1c:73:00:00:99', ['mac:00:1c:73:00:00:99']],
  // aruba-aoscx (header comments are free text unless keepText; their fields are identity)
  ['aruba-aoscx', 'hostname sw-core-1', ['name:sw-core-1']],
  ['aruba-aoscx', 'user netops group administrators password ciphertext AQBapX', ['account:netops']],
  ['aruba-aoscx', '! Hostname               : loc0-ms-sw1', ['name:loc0-ms-sw1'], { keepText: true }],
  ['aruba-aoscx', '! Chassis Serial Nbr     : SG12345678', ['serial:SG12345678'], { keepText: true }],
  ['aruba-aoscx', '! Product Serial Number  : CN12AB34CD', ['serial:CN12AB34CD'], { keepText: true }],
  ['aruba-aoscx', '! Base MAC Address       : 9460d5-000001', ['mac:9460d5-000001'], { keepText: true }],
  ['aruba-aoscx', '! System Contact         : noc@corp.acme.net', ['text:System Contact         : noc@corp.acme.net']],
  ['aruba-aoscx', '! System Location        : Rack 4, Building 2', ['text:System Location        : Rack 4, Building 2']],
  ['aruba-aoscx', '! System Location        : Rack 4, Building 2', [], { keepText: true }], // contact and location are free text
  ['aruba-aoscx', '! Hostname               : loc0-ms-sw1', ['text:Hostname               : loc0-ms-sw1']],
  ['aruba-aoscx', '    system-mac 94:60:d5:00:00:01', ['mac:94:60:d5:00:00:01']],
  ['aruba-aoscx', '    active-gateway ip mac 12:00:00:00:6b:00', ['mac:12:00:00:00:6b:00']],
  ['aruba-aoscx', 'snmp-server system-contact xxx@isnic.is', ['text:xxx@isnic.is']],
  ['aruba-aoscx', 'snmp-server system-location ISNIC - Katrinartun', ['text:ISNIC - Katrinartun']],
  // aruba-aosswitch
  ['aruba-aosswitch', 'hostname "HP-2920-core"', ['name:HP-2920-core']],
  ['aruba-aosswitch', 'password manager user-name "netadmin" sha256 "x"', ['account:netadmin']],
  ['aruba-aosswitch', 'aaa port-access supplicant 1 identity "supp-user" secret "x"', ['account:supp-user']],
  ['aruba-aosswitch', 'aaa authentication local-user "oxidized-backup" group "backup" password sha1 x', ['account:oxidized-backup']],
  ['aruba-aosswitch', 'ip dns domain-name "corp.acme.org"', ['name:corp.acme.org']],
  ['aruba-aosswitch', 'snmpv3 engineid "00:00:00:0b:00:00:aa:aa:aa:aa:aa:aa"', ['serial:00:00:00:0b:00:00:aa:aa:aa:aa:aa:aa']],
  ['aruba-aosswitch', '; Serial Number : SG9ZJY40AB', ['serial:SG9ZJY40AB'], { keepText: true }],
  // aruba-wlc
  ['aruba-wlc', 'mgmt-user netops root 8a7bcd0123456789', ['account:netops']],
  ['aruba-wlc', 'mgmt-user ssh-pubkey client-cert master-cert jdoe read-only', ['account:jdoe']],
  ['aruba-wlc', '    essid "CorpNetwork"', ['name:CorpNetwork']],
  ['aruba-wlc', '!   Serial No.   :            U90000A', ['serial:U90000A'], { keepText: true }],
  ['huawei-vrp', '# Device: NE40E Router', [], { keepText: true }], // a model, not a host
  // cisco-ios
  ['cisco-ios', 'hostname CORE-RTR-01', ['name:CORE-RTR-01']],
  ['cisco-ios', 'ip domain name corp.acme.com', ['name:corp.acme.com']],
  ['cisco-ios', 'ip domain-name corp.acme.com', ['name:corp.acme.com']],
  ['cisco-ios', 'ip domain name vrf Mgmt-intf corp.acme.com', ['name:corp.acme.com']],
  ['cisco-ios', 'snmp-server location Building 4, Room 12', ['text:Building 4, Room 12']],
  ['cisco-ios', ' subject-name cn=IOS-Self-Signed-Certificate-329331437', ['name:IOS-Self-Signed-Certificate-329331437']],
  ['cisco-ios', ' subject-name CN=vpn.acme.com,OU=IT', ['name:vpn.acme.com', 'name:IT']],
  // final review: identity rows that were missing
  ['cisco-ios', 'snmp-server chassis-id FTX1234A0BC', ['serial:FTX1234A0BC']],
  ['cisco-ios', 'snmp-server chassis-id rack 4 unit FTX1234A0BC', ['serial:rack 4 unit FTX1234A0BC'], { keepText: true }],
  ['fortinet-fortigate', '    set serial-number "FGT60F0000000001"', ['serial:FGT60F0000000001'], { parents: ['config system central-management'] }],
  ['cisco-ios', ' ppp pap sent-username acme-site7 password 0 Zx9', ['account:acme-site7']],
  ['cisco-ios', ' ppp chap hostname acme-site7', ['name:acme-site7']], // the host-name row: a login all the same
  ['fortinet-fortigate', '        set username "site7@isp-acme.net"', ['account:site7@isp-acme.net'], { parents: ['config system interface', 'edit "wan1"'] }],
  ['fortinet-fortigate', '        set ddns-username "acme-ddns"', ['account:acme-ddns'], { parents: ['config system ddns', 'edit 1'] }],
  ['fortinet-fortigate', '        set username "admin"', []], // a factory-default account
  ['mikrotik-routeros', '/interface ovpn-client add connect-to=10.0.0.1 name=ovpn1 user=acme-vpn', ['account:acme-vpn']],
  ['mikrotik-routeros', 'add connect-to=10.0.0.1 name=sstp1 user=acme-sstp', ['account:acme-sstp'], { parents: ['/interface sstp-client'] }],
  ['mikrotik-routeros', '/interface lte apn add apn=internet user=acme-lte', ['account:acme-lte']],
  ['mikrotik-routeros', '/interface bridge add name=br1 user=x', []], // not a menu that has an account
  ['cisco-ios', 'ip host core-sw7 10.0.0.7', ['name:core-sw7']],
  ['cisco-ios', 'ip host vrf MGMT core-sw7 10.0.0.7', ['name:core-sw7']],
  ['cisco-ios', 'ipv6 host core-sw7 fd00::7', ['name:core-sw7']],
  ['juniper-junos', 'set system login user jdoe full-name "Jane Doe"', ['account:jdoe', 'account:Jane Doe'], { keepText: true }],
  ['juniper-junos', '            full-name "Jane Doe";', ['account:Jane Doe'], { parents: ['system', 'login', 'user jdoe'] }],
  ['vyos', "set system login user jdoe full-name 'Jane Doe'", ['account:jdoe', 'account:Jane Doe']],
  ['cisco-ios', ' subject-name CN=vpn7.acme-freight.com, O=Acme Freight Pty, OU=Net, C=AU', ['name:vpn7.acme-freight.com', 'name:Acme Freight Pty', 'name:Net']],
  ['cisco-ios', ' subject-name /C=AU/O=Acme Freight/CN=vpn7/serialNumber=FTX1234A0BC', ['name:Acme Freight', 'name:vpn7', 'serial:FTX1234A0BC']],
  ['juniper-junos', 'set security pki local-certificate subject "CN=vpn7,O=Acme Freight,C=AU"', ['name:vpn7', 'name:Acme Freight']],
  ['cisco-ios', ' base-dn dc=acme-freight,dc=com', ['name:acme-freight', 'name:com']],
  ['cisco-ios', ' bind authenticate root-dn cn=ldapbind,ou=svc accounts,dc=acme-freight,dc=com password 0 Zx9', ['name:ldapbind', 'name:svc accounts', 'name:acme-freight', 'name:com']],
  ['fortinet-fortigate', '        set dn "ou=people,dc=acme-freight,dc=com"', ['name:people', 'name:acme-freight', 'name:com'], { parents: ['config user ldap', 'edit "LDAP1"'] }],
  ['paloalto-panos', '          <base>dc=acme-freight,dc=com</base>', ['name:acme-freight', 'name:com']],
  ['paloalto-panos', '          <bind-dn>cn=svc bind,dc=acme-freight,dc=com</bind-dn>', ['name:svc bind', 'name:acme-freight', 'name:com']],
  ['cisco-ios', ' o=x', []], // one short attribute is not a distinguished name
  ['mikrotik-routeros', 'add c=1 l=2', []],
  ['cisco-ios', ' street-address 12 Harbour Road, Portside', ['text:12 Harbour Road, Portside'], { keepText: true }],
  ['cisco-ios', ' phone-number +61255500147', ['text:+61255500147'], { keepText: true }],
  ['cisco-ios', ' contact-email-addr noc@acme-freight.com', ['account:noc@acme-freight.com']],
  ['cisco-ios', ' customer-id AcmeFreight77', ['serial:AcmeFreight77']],
  ['cisco-ios', ' site-id Portside-DC2', ['serial:Portside-DC2']],
  ['cisco-ios', ' contract-id 94471120', ['serial:94471120']],
  ['cisco-nxos', '  streetaddress 12 Harbour Road, Portside', ['text:12 Harbour Road, Portside'], { keepText: true }],
  ['cisco-nxos', '  phone-contact +61255500147', ['text:+61255500147'], { keepText: true }],
  ['cisco-nxos', '  email-contact noc@acme-freight.com', ['account:noc@acme-freight.com']],
  // cisco-nxos
  ['cisco-nxos', 'hostname NEXUS-LEAF-01', ['name:NEXUS-LEAF-01']],
  ['cisco-nxos', 'switchname nxos-sw1', ['name:nxos-sw1']],
  ['cisco-nxos', 'username netops password 5 x role network-admin', ['account:netops']],
  ['cisco-nxos', 'ip domain-name dc.acme.com', ['name:dc.acme.com']],
  ['cisco-nxos', '  mac-address 0011.2233.4455', ['mac:0011.2233.4455']],
  // cumulus-linux
  ['cumulus-linux', 'net add hostname leaf01', ['name:leaf01']],
  ['cumulus-linux', 'hostname leaf01', ['name:leaf01']],
  ['cumulus-linux', 'nv set system hostname leaf01', ['name:leaf01']],
  ['cumulus-linux', '    clagd-sys-mac 44:38:39:BE:EF:AA', ['mac:44:38:39:BE:EF:AA']],
  ['cumulus-linux', '    hwaddress 44:38:39:22:01:aa', ['mac:44:38:39:22:01:aa']],
  // extreme-exos
  ['extreme-exos', 'configure snmp sysname "exos-switch-01"', ['name:exos-switch-01']],
  ['extreme-exos', 'configure mlag peer "peer1" lacp-mac 00:04:96:00:00:01', ['mac:00:04:96:00:00:01']],
  // extreme-voss
  ['extreme-voss', 'prompt "VSP-8404-core"', ['name:VSP-8404-core']],
  ['extreme-voss', 'sys-name "VSP-8404-core"', ['name:VSP-8404-core']],
  ['extreme-voss', 'snmp-server location "Rack 4"', ['text:Rack 4']],
  ['extreme-voss', 'dvr gateway-mac 00:00:5e:00:01:01', ['mac:00:00:5e:00:01:01']],
  // fortinet-fortigate
  ['fortinet-fortigate', '    set hostname "FGT-FW-01"', ['name:FGT-FW-01']],
  ['fortinet-fortigate', '    set alias "Branch 12 firewall"', ['text:Branch 12 firewall']],
  ['fortinet-fortigate', '    set alias ""', []],
  ['fortinet-fortigate', '    set host-domain-name-suffix "corp.acme.com"', ['name:corp.acme.com']],
  ['fortinet-fortigate', '    edit "jsmith"', ['account:jsmith'], { parents: ['config user local'] }],
  ['fortinet-fortigate', '    edit "jsmith"', []], // an edit outside `config user local` names an object
  // huawei-vrp
  ['huawei-vrp', 'sysname SW-CORE-01', ['name:SW-CORE-01']],
  ['huawei-vrp', ' local-user netops password irreversible-cipher x', ['account:netops']],
  ['huawei-vrp', 'ssh user netops authentication-type password', ['account:netops']],
  ['huawei-vrp', 'snmp-agent usm-user v3 contoso-nms group contoso-nms', ['account:contoso-nms']],
  ['huawei-vrp', 'snmp-agent sys-info contact Systeembeheerder', ['text:Systeembeheerder']],
  ['huawei-vrp', 'snmp-agent sys-info location Somewhere in the cloud', ['text:Somewhere in the cloud']],
  ['huawei-vrp', 'snmp-agent sys-info version v3', []],
  // juniper-junos
  ['juniper-junos', '    host-name router1;', ['name:router1']],
  ['juniper-junos', '    domain-name corp.acme.net;', ['name:corp.acme.net']],
  ['juniper-junos', 'set system login user jsmith uid 2000', ['account:jsmith']],
  ['juniper-junos', '        user jsmith {', ['account:jsmith'], { parents: ['system', 'login'] }],
  ['juniper-junos', '        user * {', [], { parents: ['system', 'syslog'] }],
  [
    'juniper-junos',
    'set system login user jsmith authentication ssh-rsa "ssh-rsa AAAAB3NzaC1yc2E jsmith@laptop"',
    ['account:jsmith', 'token:ssh-rsa AAAAB3NzaC1yc2E jsmith@laptop'],
  ],
  ['juniper-junos', '        ssh-ed25519 "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"; ## SECRET-DATA', ['token:ssh-ed25519 AAAAC3NzaC1lZDI1NTE5']],
  ['juniper-junos', '        ecdsa "ecdsa-sha2-nistp256 AAAAE2VjZHNh";', ['token:ecdsa-sha2-nistp256 AAAAE2VjZHNh']],
  ['juniper-junos', '    mac 00:1c:73:00:00:01;', ['mac:00:1c:73:00:00:01']],
  ['juniper-junos', '    mac 240 {', []],
  // mikrotik-routeros
  ['mikrotik-routeros', 'set name=core-rtr', ['name:core-rtr'], { parents: ['/system identity'] }],
  ['mikrotik-routeros', '/interface pppoe-client add name=pppoe-out1 user=jdoe@isp.net password=x', ['account:jdoe@isp.net']],
  ['mikrotik-routeros', 'add name=pppoe-out1 user=jdoe', ['account:jdoe'], { parents: ['/interface pppoe-client'] }],
  ['mikrotik-routeros', '/user add name=jsmith group=full', ['account:jsmith']],
  ['mikrotik-routeros', 'add name=jsmith group=full', ['account:jsmith'], { parents: ['/user'] }],
  ['mikrotik-routeros', 'add name=bridge', [], { parents: ['/interface bridge'] }],
  ['mikrotik-routeros', '# software id = WZ00-84LP', ['serial:WZ00-84LP']],
  ['mikrotik-routeros', 'add admin-mac=48:A9:8A:00:00:01 auto-mac=no name=bridge', ['mac:48:A9:8A:00:00:01']],
  ['mikrotik-routeros', '/snmp set contact="Jane Doe" location="Riga, Latvia" enabled=yes', ['text:Jane Doe', 'text:Riga, Latvia']],
  ['mikrotik-routeros', 'add action=drop chain=input comment="drop from Jane\'s laptop"', ['text:drop from Jane\'s laptop']],
  ['mikrotik-routeros', 'add action=drop chain=input comment=temp-block', ['text:temp-block']],
  ['mikrotik-routeros', '/system note set note="Call Jane on 555 0100"', ['text:Call Jane on 555 0100']],
  // nokia-sros
  ['nokia-sros', '/configure system name "PE1-Sydney"', ['name:PE1-Sydney']],
  ['nokia-sros', '        name "PE1-Sydney"', ['name:PE1-Sydney'], { parents: ['configure', 'system'] }],
  ['nokia-sros', '        name "PE1-Sydney"', []], // a name outside `system` names an object
  ['nokia-sros', '                    user "netops" {', ['account:netops']],
  ['nokia-sros', '                    user "admin" {', []],
  ['nokia-sros', '    chassis-mac 00:00:5e:00:53:01', ['mac:00:00:5e:00:53:01']],
  ['nokia-sros', '        contact "john smith"', ['text:john smith'], { parents: ['configure', 'system'] }],
  ['nokia-sros', '        location "42 Wallaby Way, Sydney"', ['text:42 Wallaby Way, Sydney'], { parents: ['configure', 'system'] }],
  ['nokia-sros', '            location "cf3:/scripts/check.py"', [], { parents: ['configure', 'system', 'script-control', 'script "check"'] }],
  ['nokia-sros', '/configure system location "42 Wallaby Way, Sydney"', ['text:42 Wallaby Way, Sydney']],
  ['juniper-junos', '    contact "john smith";', ['text:john smith'], { parents: ['snmp'] }],
  // paloalto-panos
  ['paloalto-panos', 'set deviceconfig system hostname pa-fw-01', ['name:pa-fw-01']],
  ['paloalto-panos', '        hostname fw1;', ['name:fw1']],
  ['paloalto-panos', '          <hostname>firewall-01</hostname>', ['name:firewall-01']],
  ['paloalto-panos', 'set mgt-config users jsmith phash x', ['account:jsmith']],
  ['paloalto-panos', '      jsmith {', ['account:jsmith'], { parents: ['config', 'mgt-config', 'users'] }],
  ['paloalto-panos', '      <entry name="jsmith">', ['account:jsmith'], { parents: ['config', 'mgt-config', 'users'] }],
  ['paloalto-panos', '      <entry name="web servers">', [], { parents: ['config', 'shared', 'address'] }],
  ['paloalto-panos', 'set mgt-config users jsmith public-key c3NoLXJzYSBBQUFB', ['account:jsmith', 'token:c3NoLXJzYSBBQUFB']],
  ['paloalto-panos', 'set deviceconfig system login-banner "Property of Acme Corp"', ['text:Property of Acme Corp']],
  ['paloalto-panos', '        login-banner "Authorized { only }";', ['text:Authorized { only }']],
  ['paloalto-panos', '          <login-banner>Authorized access only.</login-banner>', ['text:Authorized access only.']],
  // SNMP contact and location forms from the corpus (fix round 1)
  ['paloalto-panos', '              location ntc;', ['text:ntc'], { parents: ['deviceconfig', 'system', 'snmp-setting', 'snmp-system'] }],
  ['paloalto-panos', '              contact "john smith";', ['text:john smith'], { parents: ['deviceconfig', 'system', 'snmp-setting', 'snmp-system'] }],
  ['paloalto-panos', 'set deviceconfig system snmp-setting snmp-system contact "Jane Doe"', ['text:Jane Doe']],
  ['paloalto-panos', 'set deviceconfig system snmp-setting snmp-system location Sydney', ['text:Sydney']],
  ['paloalto-panos', '              <contact>Jane Doe</contact>', ['text:Jane Doe'], { parents: ['config', 'snmp-setting', 'snmp-system'] }],
  ['paloalto-panos', '              <location>Sydney DC 2</location>', ['text:Sydney DC 2'], { parents: ['config', 'snmp-setting', 'snmp-system'] }],
  ['paloalto-panos', '              <location>Sydney DC 2</location>', [], { parents: ['config', 'shared', 'region'] }],
  // vyos (VyOS and EdgeOS)
  ['vyos', 'set system host-name edge1', ['name:edge1']],
  ['vyos', 'set system domain-name corp.acme.net', ['name:corp.acme.net']],
  ['vyos', "set system domain-search domain 'corp.acme.net'", ['name:corp.acme.net']],
  ['vyos', '        domain-search corp.acme.net', ['name:corp.acme.net']],
  ['vyos', 'set system login user jsmith authentication encrypted-password x', ['account:jsmith']],
  ['vyos', '        user jsmith {', ['account:jsmith'], { parents: ['system', 'login'] }],
  ['vyos', "set interfaces pppoe pppoe0 authentication user 'jdoe'", ['account:jdoe']],
  ['vyos', "set interfaces pppoe pppoe0 authentication username 'jdoe'", ['account:jdoe']],
  ['vyos', "set service dns dynamic name service-pppoe0 username 'ddns-user'", ['account:ddns-user']],
  ['vyos', "set interfaces ethernet eth0 mac '00:1b:44:11:3a:b8'", ['mac:00:1b:44:11:3a:b8']],
  ['vyos', 'set interfaces bonding bond0 mac-address 00:1b:44:11:3a:b9', ['mac:00:1b:44:11:3a:b9']],
  ['vyos', 'set system login user jsmith authentication public-keys laptop key AAAAB3NzaC1yc2E', ['account:jsmith', 'token:AAAAB3NzaC1yc2E']],
  ['vyos', "                key 'AAAAB3NzaC1yc2E'", ['token:AAAAB3NzaC1yc2E'], { parents: ['system', 'login', 'user jsmith', 'authentication', 'public-keys laptop'] }],
  ['vyos', 'set interfaces wireguard wg0 peer site2 public-key yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', ['token:yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=']],
  ['vyos', "set service snmp contact 'ops@corp.acme.net'", ['text:ops@corp.acme.net']],
  ['vyos', "set service snmp location 'The Internet'", ['text:The Internet']],
];

// Free text (D3 rule 4) on every platform.
const FREE_TEXT: readonly Case[] = [
  ['cisco-ios', ' description Uplink to ISP circuit 12345', ['text:Uplink to ISP circuit 12345']],
  ['cisco-ios', ' description Uplink to ISP circuit 12345', [], { keepText: true }],
  ['cisco-ios', 'access-list 10 remark Permit Jane Doe', ['text:Permit Jane Doe']],
  ['cisco-ios', 'access-list 10 remark Permit Jane Doe', [], { keepText: true }],
  ['juniper-junos', '        description "WAN to ISP";', ['text:WAN to ISP']],
  ['vyos', "set firewall name WAN-IN rule 10 description 'Allow established'", ['text:Allow established']],
  ['fortinet-fortigate', '        set comments "Jane asked for this"', ['text:Jane asked for this']],
  ['huawei-vrp', ' alias uplink-to-core', ['text:uplink-to-core']],
  ['paloalto-panos', '  <description>Web tier</description>', ['text:Web tier']],
  ['cisco-ios', ' description sftext-3', []], // already a placeholder
  ['cisco-ios', ' no description', []],
  ['cisco-ios', ' description host-name fw1.acme.net', ['text:host-name fw1.acme.net']], // text wins over the words inside it
];

// Comment lines (D3 rule 4): whole body is text unless kept.
const COMMENTS: readonly Case[] = [
  ['cisco-ios', '! Rack 4, owned by Jane Doe', ['text:Rack 4, owned by Jane Doe']],
  ['cisco-ios', '! Rack 4, owned by Jane Doe', [], { keepText: true }],
  ['juniper-junos', '/* Jane Doe */', ['text:Jane Doe']],
  ['vyos', '// Jane Doe', ['text:Jane Doe']],
  ['cisco-ios', '!', []],
  ['cisco-ios', '!!!!', []],
  ['cisco-ios', '! ------------------------------', []],
  ['cisco-ios', '! sentriflow-disable-next-line NET-DOC-001', []],
  ['cisco-ios', '! sentriflow-disable-next-line NET-DOC-001 -- Jane approved this', ['text:Jane approved this']],
  ['cisco-ios', '! sentriflow-disable-next-line NET-DOC-001 -- Jane approved this', [], { keepText: true }],
  ['cisco-ios', '! sentriflow-team call Jane Doe', ['text:sentriflow-team call Jane Doe']], // not a directive
  ['cisco-ios', '! sentriflow-disable-next-line', ['text:sentriflow-disable-next-line']], // no rule id: not a directive
  ['juniper-junos', '/* sentriflow-disable-file JUN-SYS-003 -- lab box */', ['text:lab box']],
  ['mikrotik-routeros', '# Jane Doe 0412 managed by RouterOS', ['text:Jane Doe 0412 managed by RouterOS']],
  ['mikrotik-routeros', '# jan/02/1970 00:00:00 by RouterOS 6.48.6', []],
  ['cisco-ios', '! Command: show running-config', []],
  ['cisco-nxos', '!Command: show running-config', []],
  ['cisco-ios', '!RANCID-CONTENT-TYPE: cisco', []],
  ['juniper-junos', '## Last changed: 2024-03-12 19:57:59 PDT', []],
  ['juniper-junos', '## Last commit: 2024-12-06 11:41:05 UTC by root', []],
  ['vyos', '// vyos-config-version: "broadcast-relay@1:cluster@1"', []],
  ['vyos', '/* === vyatta-config-version: "cluster@1:config-management@1" === */', []],
  ['mikrotik-routeros', '# 2024-12-06 11:41:05 by RouterOS 7.16', []],
  ['mikrotik-routeros', '# by RouterOS 6.49.6', []],
  ['mikrotik-routeros', '# 2024-12-06 11:41:05 by RouterOS 7.16beta3', []],
  ['mikrotik-routeros', '# jane doe by RouterOS 7.16', ['text:jane doe by RouterOS 7.16']], // two words that are no date and time
  ['mikrotik-routeros', '# 2024-12-06 11:41:05 by RouterOS acme-hq', ['text:2024-12-06 11:41:05 by RouterOS acme-hq']], // no version
  ['mikrotik-routeros', '# model = RB5009UPr+S+', []],
  ['huawei-vrp', '# display current-configuration', []],
  ['huawei-vrp', '#', []],
  ['nokia-sros', '# TiMOS-B-26.3.R1 both/x86_64 Nokia 7750 SR-1', []],
  ['nokia-sros', '# Configuration format version 26.3 revision 0', []],
  ['aruba-aoscx', '!Version ArubaOS-CX PL.10.13.0005', []],
  ['aruba-aosswitch', '; JL322A Configuration Editor; Created on release #WC.16.11.0028', []],
  ['arista-eos', '! device: localhost (vEOS, EOS-4.21.1.1F)', []], // localhost is a kept name
  ['cisco-ios', '!! IOS XR Configuration 7.3.2', []],
  ['cisco-ios', '!! Last configuration change at Wed Aug 17 16:49:00 2016 by vagrant', ['account:vagrant']],
  ['fortinet-fortigate', '#config-version=FGVMK6-6.4.4-FW-build1803-201209:opmode=1:vdom=0:user=admin', []],
];

const label = (c: Case): string => `${c[0]} | ${c[1]}${c[3] ? ` | ${JSON.stringify(c[3])}` : ''}`;

describe('identityValues: D8 statements', () => {
  for (const c of D8) {
    test(label(c), () => expect(found(c[0], c[1], c[3])).toEqual([...c[2]]));
  }
});

describe('identityValues: free text', () => {
  for (const c of FREE_TEXT) {
    test(label(c), () => expect(found(c[0], c[1], c[3])).toEqual([...c[2]]));
  }
});

describe('identityValues: comment lines', () => {
  for (const c of COMMENTS) {
    test(label(c), () => expect(found(c[0], c[1], c[3])).toEqual([...c[2]]));
  }
});

describe('identityValues: shape of the result', () => {
  const all = [...D8, ...FREE_TEXT, ...COMMENTS];

  test('values are sorted, non-overlapping, non-empty and carry a kind of their category', () => {
    const kindsOf: Record<string, readonly string[]> = {
      account: ['user'],
      name: ['host', 'domain', 'name'],
      serial: ['serial'],
      mac: ['mac'],
      text: ['text', 'personal'],
      token: ['key'],
    };
    for (const c of all) {
      const values = run(c[0], c[1], c[3]);
      let last = 0;
      for (const v of values) {
        expect(v.start).toBeGreaterThanOrEqual(last);
        expect(v.end).toBeGreaterThan(v.start);
        expect(v.end).toBeLessThanOrEqual(c[1].length);
        expect(kindsOf[v.category]).toContain(v.kind);
        last = v.end;
      }
    }
  });

  test('with no detected platform, every row applies (a superset of the platform result)', () => {
    for (const c of all) {
      const known = found(c[0], c[1], c[3]);
      const unknown = found(undefined, c[1], c[3]);
      for (const v of known) expect(unknown).toContain(v);
    }
  });

  test('a row of another platform does not apply', () => {
    expect(found('cisco-ios', 'local-user netadmin password cipher x')).toEqual([]);
    expect(found('cisco-ios', 'user-name "netadmin"')).toEqual([]);
    expect(found('huawei-vrp', 'ip domain name acme.com')).toEqual([]);
    expect(found('aruba-wlc', 'user any svc-dhcp permit')).toEqual([]);
  });

  test('host-name and `username` rows apply on every platform (a mixed fragment keeps no identity)', () => {
    expect(found('cisco-ios', 'set system host-name edge1')).toEqual(['name:edge1']);
    expect(found('cisco-ios', 'sysname SW-CORE-01')).toEqual(['name:SW-CORE-01']);
    expect(found('huawei-vrp', 'hostname CORE-RTR-01')).toEqual(['name:CORE-RTR-01']);
    expect(found('juniper-junos', 'switchname nx-core-9')).toEqual(['name:nx-core-9']);
    expect(found('huawei-vrp', 'username jsmith privilege 15')).toEqual(['account:jsmith']);
  });

  test('host names: dotted names are domains, kept and factory-default names are kept', () => {
    expect(run('vyos', 'set system host-name edge1')[0]?.kind).toBe('host');
    expect(run('mikrotik-routeros', '/system identity set name=ag1.123site.nwk.nj')[0]?.kind).toBe('domain');
    expect(found('cisco-ios', 'hostname Router')).toEqual([]);
    expect(found('cisco-ios', 'hostname Switch')).toEqual([]);
    expect(found('aruba-aoscx', 'hostname cx6300')).toEqual([]);
    expect(found('aruba-aoscx', 'hostname aruba')).toEqual([]);
    expect(found('mikrotik-routeros', '/system identity set name=MikroTik')).toEqual([]);
    expect(found('cisco-ios', 'hostname localhost')).toEqual([]);
    expect(found('cisco-ios', 'ip domain name lab.example.com')).toEqual([]);
    expect(found('cisco-ios', 'ip domain name lab.local')).toEqual(['name:lab.local']);
  });

  test('default accounts are kept in any letter case', () => {
    for (const user of DEFAULT_ACCOUNTS) {
      expect(found('cisco-ios', `username ${user} privilege 15 secret 5 x`)).toEqual([]);
      expect(found('cisco-ios', `username ${user.toUpperCase()} privilege 15 secret 5 x`)).toEqual([]);
    }
    expect([...DEFAULT_ACCOUNTS].sort()).toEqual(
      ['admin', 'root', 'cisco', 'vyos', 'ubnt', 'cumulus', 'arista', 'manager', 'operator', 'monitor'].sort()
    );
  });

  test('placeholder values are not found again (idempotence)', () => {
    expect(found('cisco-ios', 'hostname sfhost-1')).toEqual([]);
    expect(found('cisco-ios', 'username sfuser-2 privilege 15 secret 5 x')).toEqual([]);
    expect(found('cisco-ios', 'license udi pid CSR1000V sn SFSERIAL-1')).toEqual([]);
    expect(found('cisco-ios', 'snmp-server location sftext-4')).toEqual([]);
    expect(found('cisco-ios', 'ip domain name sfhost-1.d1.example.net')).toEqual([]);
    expect(found('cisco-ios', '! sftext-2')).toEqual([]);
    expect(found('cisco-ios', 'hostname <hostname>')).toEqual([]);
  });

  test('no value is found in an empty or blank line', () => {
    expect(found(undefined, '')).toEqual([]);
    expect(found(undefined, '   ')).toEqual([]);
  });
});

describe('factory defaults and kept SNMP communities (preflight C4)', () => {
  test('DEFAULT_HOSTNAMES holds the names rules judge', () => {
    for (const n of ['switch', 'aruba', 'cx', 'router', 'mikrotik', 'routerboard']) expect(DEFAULT_HOSTNAMES.has(n)).toBe(true);
    for (const n of ['switch', 'Switch', 'ARUBA', 'cx', 'CX6300', 'cx10000', 'Router', 'MikroTik', 'RouterBOARD']) expect(isDefaultHostname(n)).toBe(true);
    for (const n of ['switch1', 'core-router', 'cxa', 'cx6300a', 'arubas']) expect(isDefaultHostname(n)).toBe(false);
  });

  test('KEPT_COMMUNITIES are kept in any letter case', () => {
    expect([...KEPT_COMMUNITIES].sort()).toEqual(['community', 'default', 'private', 'public', 'snmp']);
    for (const c of ['public', 'PUBLIC', 'Private', 'community', 'SNMP', 'Default']) expect(isKeptCommunity(c)).toBe(true);
    for (const c of ['public1', 'c0mmunity', 'secret']) expect(isKeptCommunity(c)).toBe(false);
  });
});

describe('unknown tokens are not names (Task 5, from the corpus run)', () => {
  const names = [
    'TenGigabitEthernet1/1/21', // a word followed only by numbers
    'FiftyGigabitEthernet1/0/0',
    'FortyGigabitEthernet1/1/1',
    'TP-self-signed-4471120993',
    'P2P_UPLINK_TO_DC9-SPINE7_Ethernet4', // words joined by `-` and `_`
    'MLAG_PEER_DC9-L2LEAF8A_Po5',
    'RoutesOutExtV6-default-DCX1',
    'RoutesOutExt-default-DCX1_2-30',
    'EVPN_DCX_L3_OUTV6-teal-teal-DCX',
    'ZETA-MPLS-INC_mpls-site9-wan2_mpls-cloud_Ethernet6',
    'Norvane-Endpoint-Protection-FW-Vista-Win7',
    'vlan3966-Transit-MarloweCore-Agg1-to-Umber-5',
  ];
  for (const name of names) test(name, () => expect(isUnknownSecretToken(name)).toBe(false));

  test('keys of the same length are still tokens', () => {
    for (const key of ['wvCNu4AMq18nZkGhHMOIqk15/+i9HTpJCY28wJhET1P=', 'TwJ5OacwTQmFuEHs8HzrPFnQ82plIn==', 'bef01385f6d3d69607ff6d0be82dbdca214d4021']) {
      expect({ key, token: isUnknownSecretToken(key) }).toEqual({ key, token: true });
    }
  });
});

describe('NOT_A_SECRET (D3 rule 2)', () => {
  const seeds = [
    'password strength-check',
    'no password strength-check',
    'ip bgp-community new-format',
    'password encryption aes',
    'aaa password policy STRICT',
    // from the corpus parity run (Task 5)
    'set system authentication-order password',
    '    authentication-order [ password radius ];',
    '            permissions [ secret trace view ];',
    'set system login password minimum-length 12',
    'set system login password change-type character-sets',
    'set system ntp authentication-key 1 type md5',
    'set policy-options policy-statement P term TAG-COMMUNITY then accept',
    ' password expire 0',
    ' undo password alert original',
    ' local-aaa-user password policy administrator',
    'mpls ldp password required for LDP_PEERS',
    'crypto key pubkey-chain rsa',
    '   password encryption-key common',
    '   key controller',
    'set deviceconfig setting management api key lifetime 43200',
  ];
  for (const line of seeds) test(line, () => expect(NOT_A_SECRET.some((re) => re.test(line))).toBe(true));

  test('real secrets do not match', () => {
    for (const line of [
      'password 0 hunter2',
      'enable password strength',
      'username bob password 0 x',
      'snmp-server community bgp-community RO',
      'set system login user bob authentication plain-text-password-value x',
      'set system ntp authentication-key 1 value "x"',
      '   password encryption-key Zeta-Key-4471',
      'set snmp community Comm9zz authorization read-only',
      ' password simple Huawei-Pw-1',
      'mpls ldp password option 1 for LDP_PEERS 0 LdpLeak771',
      'mpls ldp password option 2 for LDP_X 7 0822455D0A16',
    ]) {
      expect(NOT_A_SECRET.some((re) => re.test(line))).toBe(false);
    }
  });
});

describe('KEPT_COMMENT (D3 rule 4)', () => {
  const kept = [
    '! Command: show running-config',
    '!Command: show running-config',
    '! device: leaf1a (vEOS, EOS-4.21.1.1F)',
    '## Last commit: 2024-12-06 11:41:05 UTC by jsmith',
    '## Last changed: 2024-03-12 19:57:59 PDT',
    '## SECRET-DATA',
    '// vyos-config-version: "broadcast-relay@1"',
    '/* === vyatta-config-version: "cluster@1" === */',
    '#config-version=FGVMK6-6.4.4-FW-build1803-201209:opmode=1:vdom=0:user=jsmith',
    '# 2024-12-06 11:41:05 by RouterOS 7.16',
    '# software id = WZ00-84LP',
    '# model = RB5009UPr+S+',
    '# serial number = C6CD0BF7A020',
    '# display current-configuration',
    '!RANCID-CONTENT-TYPE: cisco-nx',
    '#RANCID-CONTENT-TYPE: juniper',
    '# TiMOS-B-26.3.R1 both/x86_64 Nokia 7750 SR-1',
    '# Configuration format version 26.3 revision 0',
    '!Version ArubaOS-CX PL.10.13.0005',
    '; JL322A Configuration Editor; Created on release #WC.16.11.0028',
    '! Software image version: 4.21.1F',
    '# Huawei YunShan OS',
    '!! IOS XR Configuration 7.3.2',
    '!! Last configuration change at Wed Aug 17 16:49:00 2016 by vagrant',
  ];
  for (const line of kept) test(line, () => expect(KEPT_COMMENT.some((re) => re.test(line))).toBe(true));

  test('other comments are not kept', () => {
    for (const line of [
      '! Rack 4, owned by Jane Doe',
      '# Jane Doe',
      '! Last configuration change at 09:10 by jsmith',
      '// notes',
      '# Jane Doe 0412 managed by RouterOS',
      '# by RouterOS 7.16 for Jane Doe',
      '# jane doe by RouterOS 7.16',
      '# acme-hq 10:11:12 by RouterOS 7.16',
      '# 2024-12-06 jane by RouterOS 7.16',
      '# by RouterOS acme-hq',
    ]) {
      expect(KEPT_COMMENT.some((re) => re.test(line))).toBe(false);
    }
  });
});

describe('names (D9)', () => {
  test('kept names match on label boundaries', () => {
    expect(isKeptName('0.au.pool.ntp.org')).toBe(true);
    expect(isKeptName('pool.ntp.org')).toBe(true);
    expect(isKeptName('POOL.NTP.ORG')).toBe(true);
    expect(isKeptName('time.google.com')).toBe(true);
    expect(isKeptName('time.cloudflare.com')).toBe(true);
    expect(isKeptName('time.nist.gov')).toBe(true);
    expect(isKeptName('time.windows.com')).toBe(true);
    expect(isKeptName('time.apple.com')).toBe(true);
    expect(isKeptName('example.com')).toBe(true);
    expect(isKeptName('www.example.net')).toBe(true);
    expect(isKeptName('a.b.example.org')).toBe(true);
    expect(isKeptName('router.example')).toBe(true);
    expect(isKeptName('host.invalid')).toBe(true);
    expect(isKeptName('lab.test')).toBe(true);
    expect(isKeptName('localhost')).toBe(true);
    expect(isKeptName('localhost.localdomain')).toBe(true);
    expect(isKeptName('notpool.ntp.org.evil.net')).toBe(false);
    expect(isKeptName('notpool.ntp.org')).toBe(false);
    expect(isKeptName('myexample.com')).toBe(false);
    expect(isKeptName('example')).toBe(false);
    expect(isKeptName('test')).toBe(false);
    expect(isKeptName('corp.acme.com')).toBe(false);
    expect(KEPT_NAMES).toContain('pool.ntp.org');
  });

  test('domain-name shape', () => {
    for (const t of ['fw1.corp.com', 'corp.acme.net', 'ag1.123site.nwk.nj', 'a-b.example.org', 'lab.local', 'corp.com.']) {
      expect(looksLikeDomainName(t)).toBe(true);
    }
    for (const t of [
      'ge-0/0/0.0',
      'inet.0',
      'config.txt',
      'startup.cfg',
      'junos.tgz.bin',
      'archive.tar.gz',
      '15.2',
      '10.0.0.1',
      'aaaa.bbbb.cccc',
      '0011.2233.4455',
      'WAN.IN', // C5: object names in upper case are not domains
      'Fw1.corp.com',
      'nodots',
      '.corp.com',
      'corp..com',
      'corp.c',
      'corp.abcdefghijklmnopqrstuvwxy', // last label of 25 letters
      'user@corp.com',
      'fw_1.corp.com',
      '',
    ]) {
      expect(looksLikeDomainName(t)).toBe(false);
    }
  });
});

describe('unknown secret tokens (D3 rule 7)', () => {
  test('constants', () => {
    expect(TOKEN_MIN_LENGTH).toBe(24);
    expect(TOKEN_MIN_ENTROPY).toBe(3.5);
  });

  test('random keys and long hex are tokens', () => {
    expect(isUnknownSecretToken('yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=')).toBe(true); // WireGuard key, 44 chars
    expect(isUnknownSecretToken('9f86d081884c7d659a2feaa0c55ad015')).toBe(true); // 32 hex digits
    expect(isUnknownSecretToken('9F86D081884C7D659A2FEAA0C55AD0159F86D081')).toBe(true);
    expect(isUnknownSecretToken('Zx9QpL2mWv7RtY4kHs8NcB3d')).toBe(true); // 24 chars
    expect(isUnknownSecretToken('ghp_Zx9QpL2mWv7RtY4kHs8NcB3dKq7ZpL2mWv9R')).toBe(true); // one name separator in 40 characters
    expect(isUnknownSecretToken('Zx9QpL2m-Wv7RtY4kHs8N_cB3dKq7ZpL2mWv9RtY4k')).toBe(true); // base64url: two in 42
  });

  test('dense base64url tokens require at least 4.75 bits per character', () => {
    // Each repeated pair in this 32-character string lowers entropy by 1/16 bit.
    const dense = (pairs: number) =>
      '_-1a' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.slice(0, 28 - pairs) + '_-1aABC'.slice(0, pairs);
    expect(isUnknownSecretToken(dense(5))).toBe(false);
    expect(isUnknownSecretToken(dense(4))).toBe(true);
    expect(isUnknownSecretToken(dense(3))).toBe(true);
    expect(isUnknownSecretToken('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno_123456789')).toBe(false);
  });

  test('separator density selects the ordinary, dense and compound name ranges', () => {
    const ordinary = 'a1BCDEFGHIJKLMNOPQRSTUVWBB';
    // Two separators in 28 characters select the higher entropy floor.
    expect(isUnknownSecretToken(ordinary + '_-')).toBe(false);
    expect(isUnknownSecretToken(ordinary + '_-A')).toBe(true);
    const diverse = 'A0bcdefghijklmnopqrstuvwxyz123456789';
    expect(isUnknownSecretToken(diverse + '_-_-_-')).toBe(false);
    expect(isUnknownSecretToken(diverse + '_-_-_-A')).toBe(true);
  });

  for (const keepText of [false, true]) {
    test(`dense tokens are masked once with exact output spans, keepText=${keepText}`, () => {
      const value = '_-1aABCDEFGHIJKLMNOPQRSTUVWX_-1a';
      const options = { vendorId: 'cisco-ios', keepText };
      for (const token of [value, value + '=']) {
        const result = sanitizeConfig(`custom "${token}"`, options);
        expect(result.text).toBe('custom "sftoken-1"');
        expect(result.spans).toEqual([{ line: 0, start: 8, end: 17, category: 'token' }]);
        expect(sanitizeConfig(result.text, options).text).toBe(result.text);
      }
      const named = sanitizeConfig('enable password ' + value, options);
      expect(named.spans.map((span) => span.category)).toEqual(['secret']);
    });
  }

  test('names and placeholders are not tokens', () => {
    for (const t of [
      'GigabitEthernet1/0/24',
      'VERY_LONG_ROUTE_MAP_NAME_FOR_CUSTOMERS',
      'sftoken-3',
      'very-long-route-map-name-for-customers-2024',
      'Zx9QpL2mWv7RtY4kHs8NcB3', // 23 chars
      'zzzzzzzzzzzzzzzzzzzzzzzzZZZZZZZZZZZZZZZZ1111', // low entropy, not hex
      '9f86d081884c7d659a2feaa0c55ad01', // 31 hex digits
      'Zx9QpL2mWv7RtY4kHs8NcB3d!', // a character outside the alphabet
      '',
    ]) {
      expect(isUnknownSecretToken(t)).toBe(false);
    }
  });
});

// The time checks are in sanitize-statements.timing.test.ts; these run the
// same inputs once.
describe('linear time (fix round 1)', () => {
  const N = 16 * 1024;

  test('the tokenizer trims a long run of `;` or `{` in linear time', () => {
    // a run of `;` that is not at the end, in a token that ends in `;`, backtracks at every start
    for (const run of [';'.repeat(N), `${';'.repeat(N)}x;`, `${'{'.repeat(N)}x{`, `"a"${';{'.repeat(N / 2)}x;`]) {
      tokenize(run);
    }
    expect(tokenize(`host-name r1${';'.repeat(5)}`)[1]?.word).toBe('r1');
  });

  test('identityValues stays fast on 16 KiB lines', () => {
    const lines = [
      `${';'.repeat(N)}x;`,
      `hostname ${';'.repeat(N)}x;`,
      `# ${'by '.repeat(N / 3)}RouterOS`,
      `! ${'a: '.repeat(N / 3)}`,
      ` subject-name ${'cn=a,'.repeat(N / 5)}`,
      ` base-dn ${'dc=a, '.repeat(N / 6)}`,
      ` base-dn dc=a${',x'.repeat(N / 2)}`,
    ];
    for (const line of lines) {
      identityValues(line, undefined, { keepText: false, comment: commentish(line) });
    }
  });
});
