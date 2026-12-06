// Secret masking, fail closed: secret lines with
// canary values that hold spaces, quotes, escaped quotes, ";", "{", "#", a
// trailing option or a second secret keyword, unicode or a very long run are
// fed to every rule of every vendor (shipped or not). No result, failed or
// passed, may repeat the canary or any 4-character piece of it in any field,
// and neither may the engine's timeout and error logs.

import { describe, expect, test } from 'bun:test';
import { Glob } from 'bun';
import { join } from 'path';
import {
    AristaEOSSchema,
    ArubaAOSSwitchSchema,
    CiscoIOSSchema,
    CiscoNXOSSchema,
    HuaweiVRPSchema,
    JuniperJunOSSchema,
    NokiaSROSSchema,
    RuleEngine,
    SchemaAwareParser,
    getAvailableVendors,
    getVendor,
    ruleAppliesToVendor,
} from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import { getRulesByVendor } from '../src/index';

/** Words a value used to be allowed to end with (the old trailer allowlists), as the second half of a split canary. */
const TRAILER_WORDS: readonly string[] = [
    'start-time', 'type', 'tls-client-profile', 'authenticator', 'algorithm', 'ckn', 'port', 'hash2',
    'mib-view', 'acl', 'vpn-instance', 'snp-packet', 'weight', 'time-window', 'oobm', 'hostname', 'address',
    'level-1', 'authentication', 'infinite',
];

/** Canary values: every 4-character piece of each must stay out of the output. Each half of a split canary has at least 4 characters. */
export const CANARIES: readonly string[] = [
    'ZqXVj8KwJ',
    'ZqXV j8KwJ',
    'ZqXV\\" j8KwJ',
    'ZqXV" j8KwJ',
    "ZqXV' j8KwJ",
    'ZqXV; j8KwJ',
    'ZqXV{ j8KwJ',
    'ZqXV# j8KwJ',
    'ZqXV hash2',
    // A second secret keyword after the value: "secret A secret B"
    'ZqXV secret j8KwJ',
    'ZqXV key 0 j8KwJ',
    'ZqXV password j8KwJ',
    // An escaped quote, then an old trailer keyword and more of the secret
    ...TRAILER_WORDS.map((w) => `ZqXV\\" ${w} j8KwJ`),
    'ZqXVé中\u{1F511}KwJ',
    `ZqXV${'j8K'.repeat(700)}KwJ`,
];

/** How a canary is written into a line. */
type Form = 'raw' | 'quoted' | 'escaped';
const FORMS: readonly Form[] = ['raw', 'quoted', 'escaped'];

export const render = (canary: string, form: Form): string =>
    form === 'raw' ? canary : form === 'quoted' ? `"${canary}"` : `"${canary.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/** Every 4-character piece of the canary that holds one of its marker characters (Z, X, V, 8, K, J) or a non-ASCII character. */
export const pieces = (canary: string): string[] => {
    const chars = [...canary];
    const out = new Set<string>();
    for (let i = 0; i + 4 <= chars.length; i++) {
        const piece = chars.slice(i, i + 4).join('');
        if (/[ZXV8KJ]/.test(piece) || [...piece].some((c) => (c.codePointAt(0) ?? 0) > 0x7f)) out.add(piece);
    }
    return [...out];
};

export interface SecretCase {
    vendor: VendorSchema;
    /** Rules that read the secret lines: each reported template is reported by one of them. */
    rules: readonly string[];
    /** Configurations with {V} where the secret goes; each is reported by one of `rules`. */
    templates: readonly string[];
    /** Configurations whose secret is accepted (hashed, or owned by no rule here); still never repeated. */
    accepted?: readonly string[];
}

export const CASES: readonly SecretCase[] = [
    {
        vendor: CiscoIOSSchema,
        rules: ['CISCO-SEC-001', 'NET-AAA-003', 'NET-SEC-001', 'NET-SEC-004', 'CISCO-REF-002'],
        templates: [
            // CISCO-REF-002 quotes the line of an undefined ACL
            'snmp-server community {V} RO 99',
            'snmp-server user U G v3 auth sha {V} priv aes 128 {V} access NOACL',
            'tacacs-server key {V}',
            'tacacs-server key 0 {V}',
            'tacacs-server key 7 {V}',
            'radius-server host 10.0.0.5 auth-port 1812 acct-port 1813 key 0 {V}',
            'radius server R1\n address ipv4 10.0.0.1\n key 0 {V}\n pac key {V}',
            'aaa group server radius G\n server-private 10.1.1.1 auth-port 1812 key 0 {V}',
            'aaa server radius dynamic-author\n client 10.1.1.1 server-key {V}',
            'router bgp 65000\n neighbor 10.1.1.1 remote-as 65001\n neighbor 10.1.1.1 password 0 {V}',
            'interface Gi1\n ip ospf message-digest-key 1 md5 {V}\n ip ospf authentication-key 7 {V}\n isis password {V} level-1',
            'router isis\n area-password {V} authenticate snp validate\n domain-password {V}',
            'router ospf 1\n area 1 virtual-link 2.2.2.2 message-digest-key 1 md5 {V}',
            'key chain K\n key 1\n  key-string 0 {V}',
            'ntp authentication-key 1 md5 {V} 7',
            'ntp authentication-key 2 md5 {V}',
            'crypto isakmp key {V} address 10.1.1.1',
            'crypto isakmp key 0 {V} hostname peer.example.net',
            'crypto keyring KR\n pre-shared-key address 10.2.2.2 key {V}',
            'crypto ikev2 keyring KR2\n peer P1\n  pre-shared-key local {V}',
            'crypto ikev2 profile PROF\n authentication local pre-share key 0 {V}',
            'interface Serial0\n ppp chap password 0 {V}',
            'ip ftp password {V}',
            'mpls ldp neighbor 1.1.1.1 password {V}',
            'enable password {V}',
            'enable password 7 {V}',
            'line vty 0 4\n password 0 {V}',
            'username admin password 0 {V}',
            'username admin privilege 15 password {V}',
        ],
        // Type 7 is the strongest form "ip http client password" takes; type 5 and 9 are hashes
        accepted: ['ip http client password 7 {V}', 'enable secret 5 {V}', 'username admin secret 9 {V}'],
    },
    {
        vendor: CiscoNXOSSchema,
        rules: ['CISCO-SEC-002', 'NET-SEC-001', 'NET-SEC-004', 'NXOS-NTP-003'],
        templates: [
            'radius-server host 10.1.1.1 key 0 {V}',
            'radius-server host 10.1.1.1 key 7 {V} authentication accounting',
            'radius-server host 10.1.1.1 key 3 {V}',
            'tacacs-server key 0 {V}',
            'tacacs-server host 10.1.1.2 key {V} port 49 timeout 5',
            'username admin password 0 {V} role network-admin',
            // NXOS-NTP-003 reports the keyless server below it, so the template is reported and the key line is read
            'ntp authenticate\nntp authentication-key 42 md5 {V}\nntp trusted-key 42\nntp server 192.0.2.30',
        ],
    },
    {
        vendor: JuniperJunOSSchema,
        rules: ['JUN-SEC-002'],
        templates: [
            'system {\n    radius-server {\n        10.1.1.2 {\n            secret {V};\n        }\n    }\n}',
            'system {\n    tacplus-server {\n        10.1.1.3 {\n            secret {V};\n            port 49;\n        }\n    }\n}',
            'system {\n    ntp {\n        authentication-key 1 type md5 value {V};\n    }\n}',
            'protocols {\n    ospf {\n        area 0.0.0.0 {\n            interface ge-0/0/0.0 {\n                authentication {\n                    md5 1 key {V} start-time "2020-1-1.00:00:00 +0000";\n                }\n            }\n        }\n    }\n}',
            'protocols {\n    bgp {\n        group G {\n            authentication-key {V};\n        }\n    }\n}',
            'security {\n    ike {\n        policy P {\n            pre-shared-key ascii-text {V};\n        }\n    }\n}',
            'snmp {\n    v3 {\n        usm {\n            local-engine {\n                user u1 {\n                    authentication-sha {\n                        authentication-password {V};\n                    }\n                }\n            }\n        }\n    }\n}',
            'set system radius-server 10.1.1.2 secret {V}',
            'set system tacplus-server 10.1.1.3 secret {V} port 49',
            'set system ntp authentication-key 1 type md5 value {V}',
            'set protocols ospf area 0 interface ge-0/0/0 authentication md5 1 key {V}',
            'set protocols bgp group G neighbor 192.0.2.1 authentication-key {V}',
            'set protocols isis interface ge-0/0/0 level 2 hello-authentication-key {V}',
            'set security ike policy P pre-shared-key ascii-text {V}',
            'set security authentication-key-chains key-chain KC key 0 secret {V}',
        ],
    },
    {
        vendor: NokiaSROSSchema,
        rules: ['NOKIA-SEC-003', 'NOKIA-MGMT-003'],
        templates: [
            'configure\n    system\n        security\n            radius\n                server 1 address 10.0.0.1 secret {V}\n                server 2 address 10.0.0.2 secret {V} port 1812\n            exit\n        exit\n    exit\nexit',
            'configure\n    router\n        bgp\n            group "EBGP"\n                authentication-key {V}\n            exit\n        exit\n    exit\nexit',
            'configure\n    system\n        time\n            ntp\n                authentication-key 1 key {V} type message-digest\n            exit\n        exit\n    exit\nexit',
            'configure\n    system\n        security\n            keychain "KC"\n                direction\n                    bi\n                        entry 1 key {V} algorithm aes-128-cmac-96\n                    exit\n                exit\n            exit\n        exit\n    exit\nexit',
            'configure\n    macsec\n        connectivity-association "ca1" create\n            static-cak\n                pre-shared-key 1 encryption-type aes-128-cmac create\n                    cak {V}\n                exit\n            exit\n        exit\n    exit\nexit',
            'configure {\n    system {\n        security {\n            aaa {\n                remote-servers {\n                    tacplus {\n                        server 1 {\n                            address 10.0.0.1\n                            secret {V}\n                        }\n                    }\n                }\n            }\n        }\n    }\n}',
            'configure {\n    router "Base" {\n        ospf 0 {\n            area 0.0.0.0 {\n                interface "to-r2" {\n                    message-digest-key 1 {\n                        md5 {V}\n                    }\n                }\n            }\n        }\n    }\n}',
            '/configure system security aaa remote-servers radius server 1 secret {V}',
            'configure\n    system\n        snmp\n            community {V} r version both\n        exit\n    exit\nexit',
        ],
    },
    {
        vendor: HuaweiVRPSchema,
        rules: ['HUAWEI-SEC-001', 'HUAWEI-AAA-001', 'HUAWEI-AAA-003', 'HUAWEI-SYS-002'],
        templates: [
            'bgp 100\n peer 10.1.1.1 password simple {V}',
            'ospf 1\n area 0.0.0.0\n  authentication-mode md5 1 plain {V}',
            'interface GigabitEthernet0/0/1\n isis authentication-mode md5 plain {V} level-1',
            'radius-server template RT\n radius-server shared-key simple {V}',
            'radius-server template RT\n radius-server authentication 10.1.1.1 1812 shared-key simple {V} weight 80',
            'radius-server template RT\n radius-server shared-key {V}',
            'ike peer P1\n pre-shared-key simple {V}',
            'ntp-service authentication-keyid 1 authentication-mode md5 plain {V}',
            'super password level 15 simple {V}',
            'user-interface vty 0 4\n set authentication password simple {V}',
            'snmp-agent community read {V}',
            'snmp-agent community read simple {V}',
            'snmp-agent community write {V} mib-view all acl 2000',
            'aaa\n local-user admin password simple {V}',
            'aaa\n local-user admin password cipher {V}',
            'hwtacacs-server template HT\n hwtacacs-server shared-key simple {V}',
            'hwtacacs-server template HT\n hwtacacs-server authentication 10.1.1.1 49 shared-key {V}',
        ],
    },
    {
        vendor: ArubaAOSSwitchSchema,
        rules: ['AOSSW-SEC-004'],
        templates: [
            'password manager user-name "manager" plaintext {V}',
            'password manager user-name "plaintext" plaintext {V}',
            'radius-server host 10.0.0.20 key {V}',
            'radius-server host 10.0.0.20 key {V} dyn-authorization',
            'radius-server key {V}',
            'tacacs-server host 10.0.0.21 key {V}',
            'sntp authentication key-id 1 authentication-mode md5 key-value {V}',
            'aaa port-access supplicant 1 identity "secret" secret {V}',
            'key-chain "kc"\n   key 1\n      key-string {V}\n      exit\n   exit',
            'key-chain "kc" key 1 key-string {V}',
            'aaa port-access 1 macsec\n      mode pre-shared-key ckn 37c9c2c45ddd cak {V}',
        ],
    },
    {
        vendor: AristaEOSSchema,
        rules: ['ARISTA-SEC-001', 'ARISTA-MGMT-001', 'ARISTA-MGMT-002', 'ARISTA-MGMT-009', 'ARI-SYS-002'],
        templates: [
            'tacacs-server host 10.0.0.1 key 0 {V}',
            'tacacs-server key {V}',
            'radius-server host 10.0.0.2 vrf MGMT key 7 {V}',
            'ntp authentication-key 1 md5 0 {V}',
            'router bgp 65000\n   neighbor 192.0.2.1 password 0 {V}',
            'interface Ethernet1\n   ip ospf authentication-key {V}\n   ip ospf message-digest-key 1 md5 0 {V}\n   isis authentication key 0 {V} level-2',
            'router isis CORE\n   authentication key 0 {V} level-1',
            'management security\n   session shared-secret profile P\n      secret 1 0 {V} infinite infinite',
            'username admin secret 0 {V}',
            'enable password 0 {V}',
            'enable secret {V}',
            'snmp-server community {V} ro',
        ],
        accepted: ['username admin privilege 15 role network-admin secret sha512 {V}'],
    },
];

/**
 * Secret lines in each vendor's syntax, for every vendor, including lines
 * that rules without their own masking read (SNMP communities and trap
 * hosts, SNMPv3 users, keyword-less secrets). Only "no leak" is asserted.
 */
const EXTRA: Readonly<Record<string, readonly string[]>> = {
    'cisco-ios': [
        'snmp-server community {V} RW',
        'snmp-server host 10.1.1.1 version 2c {V}',
        'snmp-server host 10.1.1.1 vrf MGMT informs version 2c {V} udp-port 162',
        'snmp-server host 10.1.1.1 {V}',
        'snmp-server host 10.1.1.1 version 3 auth {V}',
        'line vty 0 4\n access-class 10 in\n password {V}',
        'username admin password {V} secret {V}',
        'enable secret {V}',
        'interface Gi1\n description uplink password {V}',
        'router bgp 65000\n neighbor 10.1.1.1 remote-as 65001\n neighbor 10.1.1.1 password {V} secret {V}',
        'aaa new-model\naaa group server tacacs+ T\n server-private 10.1.1.1 key {V}\nline vty 0 4\n access-class NOACL in',
        'interface Gi1\n standby 1 authentication {V}\n standby 2 authentication text {V}\n standby 3 authentication md5 key-string 7 {V}',
        'interface Gi1\n vrrp 1 authentication text {V}\n glbp 1 authentication md5 key-string {V}',
        'interface Tunnel0\n ip nhrp authentication {V}',
        'interface Gi1\n ip pim hello-authentication ah-md5 {V}',
        'key chain K macsec\n key 01\n  key-octet-string {V}\n key 02\n  key-hex-string {V}',
        'archive\n path ftp://admin:{V}@10.1.1.1/cfg',
        'snmp-server community read RO\nsnmp-server community {V} RO',
    ],
    'cisco-nxos': [
        'snmp-server community {V} group network-operator',
        'snmp-server user admin network-admin auth md5 {V} priv {V} localizedkey',
        'snmp-server host 10.1.1.1 traps version 2c {V}',
        'snmp-server host 10.1.1.1 use-vrf management\nsnmp-server host 10.1.1.1 traps version 2c {V}',
        'interface Vlan10\n  hsrp 1\n    authentication md5 key-string {V}\n  vrrp 2\n    authentication text {V}',
        'interface Ethernet1/1\n  ip ospf authentication-key 0 {V}',
        'interface Ethernet1/1\n  ip ospf message-digest-key 1 md5 0 {V}',
        'router bgp 65001\n  neighbor 198.51.100.2\n    remote-as 65002\n    password 3 {V}',
        'interface Ethernet1/1\n  ip router ospf 1 area 0.0.0.0\n  ip ospf authentication\n  ip ospf authentication-key 0 {V}\n  ip ospf message-digest-key 1 md5 0 {V}\n  no shutdown',
        'interface Vlan10\n  hsrp 1\n    authentication text {V}\n  hsrp 2\n    authentication md5 key-string {V}\n  no shutdown',
        'set-key ascii 0 {V}',
        'tacacs-server host 10.1.1.1 key 7 "{V}"',
        'radius-server host 10.1.1.2 key 0 {V} authentication accounting',
    ],
    'arista-eos': [
        'snmp-server host 10.1.1.1 version 2c {V}',
        'snmp-server community {V} ro ACL',
        'snmp-server user U G v3 auth sha {V} priv aes {V}',
        'aaa root secret {V}',
        'username admin secret sha512 {V}',
        'router bgp 65000\n   neighbor 10.1.1.1 password {V} secret {V}',
        'router bgp 65000\n   neighbor 10.1.1.1 password shared-secret profile {V}',
        'interface Vlan10\n   vrrp 1 peer authentication text {V}\n   vrrp 2 peer authentication {V}',
    ],
    'juniper-junos': [
        'snmp {\n    community {V} {\n        authorization read-only;\n    }\n}',
        'set snmp community {V} authorization read-only',
        'system {\n    root-authentication {\n        encrypted-password {V};\n    }\n}',
        'set system login user u authentication encrypted-password {V}',
        'set system radius-server 10.1.1.2 secret {V} secret {V}',
        'system {\n    radius-server {\n        10.1.1.2 secret {V} port 1812;\n    }\n}',
        'set system login user u authentication plain-text-password-value {V}',
    ],
    'nokia-sros': [
        'configure\n    system\n        security\n            snmp\n                community {V} r version both\n            exit\n        exit\n    exit\nexit',
        'configure {\n    system {\n        security {\n            snmp {\n                community {V} {\n                    access-permissions r\n                }\n            }\n        }\n    }\n}',
        'configure\n    system\n        security\n            user "admin"\n                password {V}\n            exit\n        exit\n    exit\nexit',
        'configure\n    system\n        security\n            radius\n                server 1 address 10.0.0.1 secret {V} secret {V}\n            exit\n        exit\n    exit\nexit',
        'configure\n    system\n        security\n            user "u"\n                snmp\n                    authentication hash md5 {V} privacy des-key {V}\n                exit\n            exit\n        exit\n    exit\nexit',
        'configure\n    system\n        security\n            keychain "K"\n                direction\n                    bi\n                        entry 1 ascii-key {V}\n                    exit\n                exit\n            exit\n        exit\n    exit\nexit',
    ],
    'huawei-vrp': [
        'snmp-agent target-host trap address udp-domain 10.1.1.1 params securityname {V} v2c',
        'snmp-agent community read {V} mib-view all acl 2000',
        'snmp-agent\n community read {V}\n community write cipher {V}',
        'snmp-agent usm-user v3 U authentication-mode sha {V} privacy-mode aes128 {V}',
        'aaa\n local-user admin password irreversible-cipher {V}',
        'bgp 100\n peer 10.1.1.1 password simple {V} acl {V}',
        'keychain K mode periodic weekly\n key-id 1\n  string-key {V}',
        'mka keychain K\n authentication-hex {V}\n encryption-hex {V}',
        'wlan\n security-profile name S\n  security wpa2 psk pass-phrase {V} aes',
    ],
    'aruba-aosswitch': [
        'snmp-server community {V} operator',
        'snmp-server host 10.1.1.1 community {V} trap-level all',
        'snmpv3 user U auth sha {V} priv aes {V}',
        'password port-access user-name dot1x plaintext {V}',
    ],
    'aruba-aoscx': [
        'snmp-server community {V}',
        'snmp-server host 10.1.1.1 trap version v2c community {V}',
        'snmpv3 user U auth sha auth-pass plaintext {V} priv aes priv-pass plaintext {V}',
        'radius-server host 10.1.1.1 key plaintext {V}',
        'tacacs-server host 10.1.1.2 key ciphertext {V}',
        'user admin group administrators password plaintext {V}',
        'router bgp 65000\n    neighbor 10.1.1.1 password plaintext {V}',
    ],
    'aruba-wlc': [
        'mgmt-user admin root {V}',
        'snmp-server community {V}',
        'aaa authentication-server radius R\n   host 10.1.1.1\n   key {V}\n!',
        'wlan ssid-profile S\n   wpa-passphrase {V}\n!',
        'localip 0.0.0.0 ipsec {V}',
        'masterip 10.1.1.1 ipsec {V}',
        'snmp-server user monitor auth-prot sha {V} priv-prot AES {V}',
        'wlan ssid-profile S\n   wpa-hexkey {V}\n   wep-key1 {V}\n!',
        'crypto-local ipsec-map M 10\n   ikepsk {V}\n!',
        'masterip 10.1.1.1 vlan-name V ipsec {V}',
    ],
    'fortinet-fortigate': [
        'config system admin\n    edit "admin"\n        set password {V}\n    next\nend',
        'config vpn ipsec phase1-interface\n    edit "p1"\n        set psksecret {V}\n    next\nend',
        'config system snmp community\n    edit 1\n        set name {V}\n    next\nend',
        'config user radius\n    edit "r"\n        set secret {V}\n    next\nend',
        'config system snmp user\n    edit "u"\n        set auth-pwd {V}\n        set priv-pwd {V}\n    next\nend',
        'config wireless-controller vap\n    edit "v"\n        set psk {V}\n        set keypass {V}\n    next\nend',
        'config router ospf\n    config ospf-interface\n        edit "o"\n            set authkey {V}\n            set enckey {V}\n        next\n    end\nend',
        'config system ha\n    set password2 {V}\n    set password3 {V}\nend',
        'config vpn ipsec phase1-interface\n    edit "p1"\n        set authpasswd {V}\n    next\nend',
        'config user tacacs+\n    edit "t"\n        set secondary-key {V}\n        set tertiary-key {V}\n    next\nend',
        'config router rip\n    config interface\n        edit "port1"\n            set auth-string {V}\n        next\n    end\nend',
        'config router isis\n    set auth-password-l1 {V}\n    set auth-password-l2 {V}\nend',
        'config system modem\n    set passwd1 {V}\n    set passwd2 {V}\nend',
        'config system csf\n    set fixed-key {V}\nend',
        'config system ddns\n    edit 1\n        set ddns-key {V}\n    next\nend',
        'config wireless-controller inter-controller\n    set inter-controller-key {V}\nend',
    ],
    'paloalto-panos': [
        'set mgt-config users admin phash {V}',
        'set deviceconfig system snmp-setting access-setting version v2c snmp-community-string {V}',
        'set network ike gateway G authentication pre-shared-key key {V}',
        'deviceconfig {\n    system {\n        snmp-setting {\n            access-setting {\n                version {\n                    v2c {\n                        snmp-community-string {V};\n                    }\n                }\n            }\n        }\n    }\n}',
        'set deviceconfig system snmp-setting access-setting version v3 users u authpwd {V} privpwd {V}',
    ],
    'mikrotik-routeros': [
        '/user\nadd name=admin password={V} group=full',
        '/snmp community\nadd addresses=::/0 name={V}',
        '/snmp community\nset [ find default=yes ] name={V}',
        '/ip ipsec peer\nadd address=10.1.1.1 secret={V}',
        '/interface wireless security-profiles\nset [ find default=yes ] wpa2-pre-shared-key={V}',
        '/snmp\nset enabled=yes trap-community={V}',
        '/ip ipsec identity\nadd peer=p secret={V}',
        '/interface wireless security-profiles\nset [ find default=yes ] static-key-0={V} static-key-1={V} static-key-2={V} static-key-3={V}',
        '/interface lte apn\nset pin={V}',
        '/ip ipsec identity\nadd peer=p secrets={V}',
    ],
    vyos: [
        'set system login user vyos authentication plaintext-password {V}',
        'set service snmp community {V} authorization ro',
        'set protocols bgp 65000 neighbor 10.1.1.1 password {V}',
        'set vpn ipsec authentication psk P secret {V}',
        'service {\n    snmp {\n        community {V} {\n            authorization ro\n        }\n    }\n}',
    ],
    'cumulus-linux': [
        'nv set system aaa user u password {V}',
        'nv set service snmp-server readonly-community {V} access any',
        'router bgp 65000\n neighbor 10.1.1.1 password {V}',
        'nv set system snmp-server username monitor auth-sha {V} encrypt-aes {V}',
        'nv set service snmp-server username monitor auth-md5 {V} encrypt-des {V}',
        'nv set service snmp-server readonly-community-v6 {V} access any',
        'nv set service snmp-server trap-destination 10.1.1.1 community-password {V} version 2c',
        'net add snmp-server readonly-community {V} access any',
        'net add snmp-server readonly-community-v6 {V} access any',
        'net add snmp-server username u auth-md5 {V} encrypt-des {V}',
        'net add snmp-server trap-destination 10.1.1.1 community-password {V} version 2c',
    ],
    'extreme-exos': [
        'configure snmpv3 add community {V} name {V} user v1v2c_ro',
        'create account admin admin2 encrypted {V}',
        'configure radius primary server 10.1.1.1 1812 client-ip 10.2.2.2 vr VR-Mgmt shared-secret {V}',
        'configure snmpv3 add user "monitor" authentication sha {V} privacy aes 128 {V}',
        'configure snmpv3 add user u authentication md5 {V} privacy des {V}',
        'create account admin ops {V}',
        'create netlogin local-user U {V}',
        'configure ospf vlan v10 authentication md5 1 {V}',
    ],
    'extreme-voss': [
        'snmp-server community {V} index first secname "readview"',
        'radius server host 10.1.1.1 key {V}',
        'snmp-server user monitor md5 {V}',
        'snmp-server user mon2 group g sha {V} aes {V}',
        'macsec connectivity-association ca1 connectivity-association-key {V}',
    ],
};

/** Weak secrets that are also common words of rule messages and configurations. */
const WEAK_WORDS: readonly string[] = ['admin', 'router', 'telnet', 'ssh', 'cisco', 'public', 'vlan'];

/** A clean configuration per vendor (a core fixture) and secret lines appended to it, with {W} where a weak secret goes. */
const WEAK: Readonly<Record<string, readonly [string, readonly string[]]>> = {
    'cisco-ios': ['comprehensive-router.txt', ['enable password {W}', 'username {W}2 password {W}', 'snmp-server community {W} RO', 'tacacs-server host 10.9.9.9 key {W} timeout 5', 'line vty 5 15\n password {W}\n login']],
    'cisco-nxos': ['comprehensive-nexus.txt', ['username u1 password 0 {W} role network-admin', 'snmp-server community {W} group network-operator', 'tacacs-server key 0 {W}']],
    'arista-eos': ['basic-config.txt', ['username u1 secret 0 {W}', 'snmp-server community {W} ro', 'tacacs-server key {W}', 'enable password {W}']],
    'juniper-junos': ['basic-interface.txt', ['snmp {\n    community {W} {\n        authorization read-only;\n    }\n}', 'system {\n    radius-server {\n        10.1.1.2 secret {W};\n    }\n}']],
    'nokia-sros': ['basic-config.txt', ['configure\n    system\n        security\n            snmp\n                community {W} r version both\n            exit\n            user "u1"\n                password {W}\n            exit\n        exit\n    exit\nexit']],
    'huawei-vrp': ['basic-config.txt', ['snmp-agent community read {W}', 'aaa\n local-user u1 password irreversible-cipher {W}', 'bgp 100\n peer 10.1.1.1 password simple {W}']],
    'aruba-aosswitch': ['basic-vlan.txt', ['snmp-server community "{W}" operator', 'password manager user-name "m" plaintext "{W}"', 'radius-server host 10.0.0.20 key "{W}"']],
    'aruba-aoscx': ['basic-interface.txt', ['snmp-server community {W}', 'user u1 group administrators password plaintext {W}', 'radius-server host 10.1.1.1 key plaintext {W}']],
    'aruba-wlc': ['ssid-profiles.txt', ['mgmt-user u1 root {W}', 'snmp-server community {W}', 'wlan ssid-profile S2\n   wpa-passphrase {W}\n!']],
    'fortinet-fortigate': ['basic-config.txt', ['config system admin\n    edit "u1"\n        set password {W}\n    next\nend', 'config system snmp community\n    edit 9\n        set name "{W}"\n    next\nend']],
    'paloalto-panos': ['basic-config-set.txt', ['set mgt-config users u1 phash {W}', 'set deviceconfig system snmp-setting access-setting version v2c snmp-community-string {W}']],
    'mikrotik-routeros': ['basic-config.txt', ['/user\nadd name=u1 password={W} group=full', '/snmp community\nadd addresses=::/0 name={W}']],
    vyos: ['basic-config-set.txt', ['set system login user u1 authentication plaintext-password {W}', 'set service snmp community {W} authorization ro']],
    'cumulus-linux': ['nvue-commands.txt', ['nv set system aaa user u1 password {W}', 'nv set service snmp-server readonly-community {W} access any']],
    'extreme-exos': ['basic-config.txt', ['create account admin u1 {W}', 'configure snmpv3 add community {W} name {W} user v1v2c_ro']],
    'extreme-voss': ['basic-config.txt', ['snmp-server community {W} index first secname "readview"', 'radius server host 10.1.1.1 key {W}']],
};

const isRule = (v: unknown): v is IRule =>
    typeof v === 'object' &&
    v !== null &&
    typeof (v as { id?: unknown }).id === 'string' &&
    typeof (v as { check?: unknown }).check === 'function';

/** Every rule defined under src/, shipped or not. */
const definedRules: IRule[] = [];
{
    const seen = new Set<string>();
    const srcDir = join(import.meta.dir, '..', 'src');
    for (const file of new Glob('**/*.ts').scanSync(srcDir)) {
        const mod = (await import(join(srcDir, file))) as Record<string, unknown>;
        for (const value of Object.values(mod)) {
            for (const item of Array.isArray(value) ? (value as unknown[]) : [value]) {
                if (isRule(item) && !seen.has(item.id)) {
                    seen.add(item.id);
                    definedRules.push(item);
                }
            }
        }
    }
}

/** Every rule that runs on a vendor: its shipped rules plus every defined rule that applies (NX-OS reuses IOS rules). */
const rulesFor = (vendorId: string): IRule[] => {
    const rules = [...getRulesByVendor(vendorId)];
    const ids = new Set(rules.map((r) => r.id));
    for (const r of definedRules) {
        const applies = ruleAppliesToVendor(r, vendorId) || (vendorId === 'cisco-nxos' && ruleAppliesToVendor(r, 'cisco-ios'));
        if (applies && !ids.has(r.id)) {
            rules.push(r);
            ids.add(r.id);
        }
    }
    return rules;
};

/** A rule that is not secret aware: it throws with the node's text, so the engine logs and reports it. */
const THROWS: IRule = {
    id: 'FUZZ-THROW',
    metadata: { level: 'error', obu: 'test', owner: 'test' },
    check: (node) => {
        throw new Error(`cannot judge ${node.id} (${node.rawText})`);
    },
};

interface Run {
    results: RuleResult[];
    logs: string[];
}

const ruleCache = new Map<string, IRule[]>();

/**
 * Every rule of the vendor (and THROWS) on a configuration, with timeout
 * protection on and a negative timeout, so every rule on every node is
 * logged through onTimeout, and every throw through onError.
 */
const runAll = (vendor: VendorSchema, config: string): Run => {
    const logs: string[] = [];
    let rules = ruleCache.get(vendor.id);
    if (!rules) {
        rules = [...rulesFor(vendor.id), THROWS];
        ruleCache.set(vendor.id, rules);
    }
    const engine = new RuleEngine({
        enableTimeoutProtection: true,
        executionOptions: {
            timeoutMs: -1,
            maxTimeouts: Number.MAX_SAFE_INTEGER,
            onTimeout: (ruleId, nodeId) => logs.push(`timeout ${ruleId} ${nodeId}`),
            onError: (ruleId, nodeId, error) =>
                logs.push(`error ${ruleId} ${nodeId} ${error instanceof Error ? `${error.message}\n${error.stack ?? ''}` : String(error)}`),
        },
    });
    const results = engine.run(new SchemaAwareParser({ vendor }).parse(config), rules);
    return { results, logs };
};

/** Results (failed or passed, every string field) and log lines that leak a piece of the canary. */
export const leaks = (run: Run, canary: string): string[] => {
    const bits = pieces(canary);
    const out: string[] = [];
    const check = (where: string, text: string): void => {
        const bit = bits.find((b) => text.includes(b));
        if (bit !== undefined) out.push(`${where}: ${JSON.stringify(text.slice(0, 160))} has ${JSON.stringify(bit)}`);
    };
    for (const r of run.results) {
        for (const [field, value] of Object.entries(r)) {
            if (typeof value === 'string') check(`${r.ruleId} ${r.passed ? 'pass' : 'fail'} ${field}`, value);
        }
    }
    for (const line of run.logs) check('log', line);
    return out;
};

/** The leaks found, and the number of configurations run (`cases`). */
const fuzz = (vendor: VendorSchema, templates: readonly string[]): { found: string[]; cases: number } => {
    const found: string[] = [];
    let cases = 0;
    for (const template of templates) {
        for (const canary of CANARIES) {
            for (const form of FORMS) {
                const config = `${template.replaceAll('{V}', render(canary, form))}\n`;
                cases++;
                for (const leak of leaks(runAll(vendor, config), canary)) {
                    found.push(`[${form}] ${template.split('\n').pop() ?? ''} | ${canary.slice(0, 30)} -> ${leak}`);
                }
            }
        }
    }
    return { found, cases };
};

/**
 * Configurations each fuzz test runs, pinned: the tests have a 60 s budget
 * (they took over the 5 s default on a loaded machine), and a pinned count
 * keeps that budget from hiding a shorter run. A changed table changes these
 * numbers on purpose.
 */
const FUZZ_CASES: Readonly<Record<string, number>> = {
    'arista-eos': 1326,
    'aruba-aosswitch': 1122,
    'cisco-ios': 3264,
    'cisco-nxos': 714,
    'huawei-vrp': 1734,
    'juniper-junos': 1530,
    'nokia-sros': 918,
};
const TEMPLATE_CASES: Readonly<Record<string, number>> = {
    'arista-eos': 12,
    'aruba-aosswitch': 11,
    'cisco-ios': 29,
    'cisco-nxos': 7,
    'huawei-vrp': 17,
    'juniper-junos': 15,
    'nokia-sros': 9,
};
const EXTRA_CASES: Readonly<Record<string, number>> = {
    'arista-eos': 816,
    'aruba-aoscx': 714,
    'aruba-aosswitch': 408,
    'aruba-wlc': 1020,
    'cisco-ios': 1836,
    'cisco-nxos': 1326,
    'cumulus-linux': 1122,
    'extreme-exos': 816,
    'extreme-voss': 510,
    'fortinet-fortigate': 1632,
    'huawei-vrp': 918,
    'juniper-junos': 714,
    'mikrotik-routeros': 1020,
    'nokia-sros': 612,
    'paloalto-panos': 510,
    'vyos': 510,
};
/** The reference configuration and one per weak word. */
const WEAK_CASES = 8;

describe('secret masking fails closed (fuzz)', () => {
    for (const c of CASES) {
        test(`${c.vendor.id}: no canary piece in any result field or log`, () => {
            const { found, cases } = fuzz(c.vendor, [...c.templates, ...(c.accepted ?? [])]);
            expect(found).toEqual([]);
            expect(cases).toBe(FUZZ_CASES[c.vendor.id] ?? -1);
        }, 60_000);

        test(`${c.vendor.id}: every template is reported with a plain canary`, () => {
            let cases = 0;
            const missing = c.templates.filter((template) => {
                const config = `${template.replaceAll('{V}', render('ZqXVj8KwJ', 'quoted'))}\n`;
                cases++;
                return !runAll(c.vendor, config).results.some((r) => !r.passed && c.rules.includes(r.ruleId));
            });
            expect(missing).toEqual([]);
            expect(cases).toBe(TEMPLATE_CASES[c.vendor.id] ?? -1);
        }, 60_000);
    }

    test('every vendor has extra templates', () => {
        expect(Object.keys(EXTRA).sort()).toEqual([...getAvailableVendors()].sort());
    });

    for (const [vendorId, templates] of Object.entries(EXTRA)) {
        test(`${vendorId}: every rule, extra secret lines: no canary piece in any result field or log`, () => {
            const { found, cases } = fuzz(getVendor(vendorId), templates);
            expect(found).toEqual([]);
            expect(cases).toBe(EXTRA_CASES[vendorId] ?? -1);
        }, 60_000);
    }

    describe('no over-masking: weak secrets elsewhere leave other results as they were', () => {
        const fixtures = join(import.meta.dir, '..', '..', 'core', 'test', 'fixtures');

        test('huawei-vrp: "port trunk allow-pass vlan" is not a secret (HUAWEI-IF-003 keeps its message)', async () => {
            const text = await Bun.file(join(fixtures, 'huawei-vrp', 'interface-config.txt')).text();
            const results = runAll(HuaweiVRPSchema, text).results.filter((r) => r.ruleId !== 'FUZZ-THROW');
            expect(results.some((r) => r.ruleId === 'HUAWEI-IF-003' && r.message === 'Trunk port has VLAN restrictions.')).toBe(true);
            expect(results.filter((r) => JSON.stringify(r).includes('****')).map((r) => r.ruleId)).toEqual([]);
        });
        for (const [vendorId, [fixture, templates]] of Object.entries(WEAK)) {
            test(`${vendorId}: ${fixture}`, async () => {
                const vendor = getVendor(vendorId);
                const reference = (await Bun.file(join(fixtures, vendorId, fixture)).text()).replace(/\s*$/, '\n');
                const referenceLines = reference.split('\n').length - 1;
                const keyed = (results: RuleResult[]): Map<string, RuleResult> => {
                    const out = new Map<string, RuleResult>();
                    for (const r of results) {
                        if (!r.loc || r.loc.startLine >= referenceLines) continue;
                        const base = `${r.ruleId}|${r.passed}|${r.level}|${r.loc.startLine}-${r.loc.endLine}`;
                        let n = 0;
                        while (out.has(`${base}#${n}`)) n++;
                        out.set(`${base}#${n}`, r);
                    }
                    return out;
                };
                const before = keyed(runAll(vendor, reference).results);
                let cases = 1;
                const changed: string[] = [];
                for (const word of WEAK_WORDS) {
                    const config = `${reference}${templates.map((t) => t.replaceAll('{W}', word)).join('\n')}\n`;
                    cases++;
                    for (const [key, r] of keyed(runAll(vendor, config).results)) {
                        const old = before.get(key);
                        // The virtual root's id names its last line, which the appended lines move
                        if (!old || old.nodeId.startsWith('virtual_root_line_')) continue;
                        for (const field of ['message', 'remediation', 'nodeId'] as const) {
                            if (old[field] !== r[field]) changed.push(`${word}: ${key} ${field}: ${JSON.stringify(old[field])} -> ${JSON.stringify(r[field])}`);
                        }
                    }
                }
                expect(changed).toEqual([]);
                expect(cases).toBe(WEAK_CASES);
            }, 60_000);
        }
    });

    test('the check finds a leak (a rule that echoes the canary through a field the engine does not mask)', () => {
        const echo: IRule = {
            id: 'FUZZ-ECHO',
            metadata: { level: 'info', obu: 'test', owner: 'test' },
            check: (node) => ({ passed: true, message: 'ok', ruleId: 'FUZZ-ECHO', nodeId: 'x', level: 'info', loc: node.loc }),
        };
        const run = { results: [{ ...echo.check(new SchemaAwareParser().parse('x\n')[0]!, {}) as RuleResult, ruleId: 'ZqXVj8KwJ' }], logs: [] };
        expect(leaks(run, 'ZqXVj8KwJ').length).toBeGreaterThan(0);
    });
});
