// Secret masking, fail closed (gecko#60): secret lines with canary values
// that hold spaces, quotes, escaped quotes, ";", "{", "#", unicode or a very
// long run are fed to every rule of the vendor. No result, failed or passed,
// may repeat the canary or any 4-character piece of it in its message or
// nodeId.

import { describe, expect, test } from 'bun:test';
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
} from '@sentriflow/core';
import type { RuleResult, VendorSchema } from '@sentriflow/core';
import { getRulesByVendor } from '../src/index';

/** Canary values: every 4-character piece of each must stay out of the output. */
export const CANARIES: readonly string[] = [
    'ZqXVj8KwJ',
    'ZqX Vj8KwJ',
    'ZqX\\" Vj8KwJ',
    'ZqX" Vj8KwJ',
    "ZqX' Vj8KwJ",
    'ZqX; Vj8KwJ',
    'ZqX{ Vj8KwJ',
    'ZqX# Vj8KwJ',
    'ZqX hash2',
    'ZqXé中\u{1F511}KwJ',
    `ZqX${'Vj8'.repeat(700)}KwJ`,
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
        rules: ['CISCO-SEC-001', 'NET-AAA-003', 'NET-SEC-001', 'NET-SEC-004'],
        templates: [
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
        rules: ['CISCO-SEC-002', 'NET-SEC-001', 'NET-SEC-004'],
        templates: [
            'radius-server host 10.1.1.1 key 0 {V}',
            'radius-server host 10.1.1.1 key 7 {V} authentication accounting',
            'radius-server host 10.1.1.1 key 3 {V}',
            'tacacs-server key 0 {V}',
            'tacacs-server host 10.1.1.2 key {V} port 49 timeout 5',
            'username admin password 0 {V} role network-admin',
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

const runAll = (vendor: VendorSchema, config: string): RuleResult[] =>
    new RuleEngine().run(new SchemaAwareParser({ vendor }).parse(config), getRulesByVendor(vendor.id));

/** Results (failed or passed) that leak a piece of the canary. */
export const leaks = (results: readonly RuleResult[], canary: string): string[] => {
    const bits = pieces(canary);
    const out: string[] = [];
    for (const r of results) {
        for (const text of [r.message, r.nodeId]) {
            const bit = bits.find((b) => text.includes(b));
            if (bit !== undefined) out.push(`${r.ruleId} ${r.passed ? 'pass' : 'fail'}: ${JSON.stringify(text.slice(0, 160))} has ${JSON.stringify(bit)}`);
        }
    }
    return out;
};

describe('secret masking fails closed (fuzz)', () => {
    for (const c of CASES) {
        test(`${c.vendor.id}: no canary piece in any message or nodeId`, () => {
            const found: string[] = [];
            for (const template of [...c.templates, ...(c.accepted ?? [])]) {
                for (const canary of CANARIES) {
                    for (const form of FORMS) {
                        const config = `${template.replaceAll('{V}', render(canary, form))}\n`;
                        for (const leak of leaks(runAll(c.vendor, config), canary)) {
                            found.push(`[${form}] ${template.split('\n').pop() ?? ''} -> ${leak}`);
                        }
                    }
                }
            }
            expect(found).toEqual([]);
        });

        test(`${c.vendor.id}: every template is reported with a plain canary`, () => {
            const missing = c.templates.filter((template) => {
                const config = `${template.replaceAll('{V}', render('ZqXVj8KwJ', 'quoted'))}\n`;
                return !runAll(c.vendor, config).some((r) => !r.passed && c.rules.includes(r.ruleId));
            });
            expect(missing).toEqual([]);
        });
    }
});
