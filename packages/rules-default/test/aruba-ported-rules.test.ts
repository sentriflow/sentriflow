// Aruba ported rules:
// corrections made while porting (paths, AOS-CX defaults, absent settings).
// Fail/pass fixtures for every rule are in fixture-coverage.test.ts.

import { describe, expect, test } from 'bun:test';
import { ArubaAOSCXSchema, ArubaAOSSwitchSchema, ArubaWLCSchema, RuleEngine, SchemaAwareParser, ruleAppliesToVendor } from '@sentriflow/core';
import type { IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import {
    AosCxArpInspection,
    AosCxBanner,
    AosCxBgpAuth,
    AosCxDhcpSnooping,
    AosCxHostname,
    AosCxLoginLockout,
    AosCxMacsecCipher,
    AosCxMstpRegion,
    AosCxNtpAuthentication,
    AosCxOspfAuth,
    AosCxPasswordComplexity,
    AosCxPortSecurity,
    AosCxSessionTimeout,
    AosCxSnmpv3AuthPriv,
    AosCxSnmpv3Required,
    AosCxStormControl,
    AosCxUsbDisabled,
    AaaAccountingEnabled,
    AaaConfigured,
    AosSwitchSshEnabled,
    AosSwitchTimesync,
    AosCxBgpRouterId,
    HttpDisabled,
    LoggingConfigured,
    NtpConfigured,
    RadiusKeyConfigured,
    SntpConfigured,
    SshEnabled,
    TacacsKeyConfigured,
    TelnetDisabled,
    WlcCpsecEnabled,
    WlcRadiusHost,
    WlcRadiusKey,
    WlcSsidLimit,
    WlcUserRoleFirewall,
    WlcWpa3Enterprise,
    WlcWpa3SaePassphrase,
    allAosCxRules,
    allAosSwitchRules,
} from '../src/aruba';
import { fixture, lineOf } from './helpers/rule-test';

/** Parse with `vendor` (default AOS-CX); null parses with the default (Cisco IOS) parser. */
const run = (rule: IRule, config: string, vendor: VendorSchema | null = ArubaAOSCXSchema): RuleResult[] => {
    const parser = vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser();
    return new RuleEngine().run(parser.parse(config), [rule]).filter((r) => r.ruleId === rule.id);
};
const failures = (rule: IRule, config: string, vendor: VendorSchema | null = ArubaAOSCXSchema) =>
    run(rule, config, vendor).filter((r) => !r.passed);

/** Smallest recognisable AOS-CX configuration. */
const CX = `hostname core-sw-01
interface 1/1/1
    no shutdown
`;

describe('AOS-CX: whole-configuration checks', () => {
    const configWideRules = [
        AosCxUsbDisabled,
        AosCxPasswordComplexity,
        AosCxHostname,
        AosCxBanner,
        AosCxLoginLockout,
        AosCxSessionTimeout,
        AosCxDhcpSnooping,
        AosCxArpInspection,
        AosCxMstpRegion,
        AosCxSnmpv3Required,
    ];

    test('report once, at the first statement, marked absent', () => {
        for (const rule of [AosCxUsbDisabled, AosCxPasswordComplexity, AosCxHostname, AosCxLoginLockout]) {
            const config = rule === AosCxHostname ? 'interface 1/1/1\n    no shutdown\n' : CX;
            const found = failures(rule, config);
            expect(found).toHaveLength(1);
            expect(found[0]?.absent).toBe(true);
            expect(found[0]?.nodeId).toBe(rule === AosCxHostname ? 'interface 1/1/1' : 'hostname core-sw-01');
        }
    });

    test('give no result on a Cisco IOS configuration or a fragment without AOS-CX statements', () => {
        const ios = 'hostname R1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n';
        const fragment = 'vlan 10\n    name users\n';
        for (const rule of configWideRules) {
            expect(run(rule, ios, null)).toEqual([]);
            expect(run(rule, fragment)).toEqual([]);
        }
    });

    test('give no result on an AOS-Switch configuration', () => {
        const aossw = 'hostname "SW1"\nno telnet-server\nvlan 10\n   untagged 1-10\n   exit\n';
        for (const rule of configWideRules) expect(run(rule, aossw, ArubaAOSSwitchSchema)).toEqual([]);
    });

    test('every ported AOS-CX rule is exported in allAosCxRules', () => {
        const ids = new Set(allAosCxRules.map((r) => r.id));
        for (const id of ['ARU-HARD-001', 'ARU-HARD-006', 'ARU-MGMT-005', 'ARU-L2-001', 'ARU-RTG-002', 'ARU-LOG-003']) {
            expect(ids.has(id)).toBe(true);
        }
    });
});

describe('AOS-CX: defaults and paths', () => {
    test('ARU-HARD-002: complexity without "enable" is off; minimum-length defaults to 8', () => {
        const off = failures(AosCxPasswordComplexity, `${CX}password complexity\n    minimum-length 14\n`);
        expect(off.map((r) => r.level)).toEqual(['error']);
        const defaultLength = failures(AosCxPasswordComplexity, `${CX}password complexity\n    enable\n`);
        expect(defaultLength.map((r) => r.message)).toEqual([
            'Password minimum length is 8 (the default). Recommended minimum is 12 characters.',
        ]);
    });

    test('ARU-HARD-003: no hostname means the default "switch"', () => {
        const found = failures(AosCxHostname, 'interface 1/1/1\n    no shutdown\n');
        expect(found[0]?.message).toContain('default name "switch"');
        expect(failures(AosCxHostname, 'hostname "ARUBA-CX-SW01"\ninterface 1/1/1\n')).toEqual([]);
    });

    test('ARU-HARD-004: a keyed server without "ntp authentication" is an info hint', () => {
        const found = failures(AosCxNtpAuthentication, `${CX}ntp server 10.0.0.1 key 1\n`);
        expect(found.map((r) => r.level)).toEqual(['info']);
    });

    test('ARU-HARD-006: an absent banner is an info hint', () => {
        expect(failures(AosCxBanner, CX).map((r) => r.level)).toEqual(['info']);
        expect(failures(AosCxBanner, `${CX}banner exec !\nWelcome\n!\n`)).toEqual([]);
    });

    test('ARU-MGMT-004: the lockout statement is read with the AOS-CX syntax', () => {
        expect(failures(AosCxLoginLockout, `${CX}aaa authentication limit-login-attempts 5 lockout-time 600\n`)).toEqual([]);
    });

    test('ARU-MGMT-005: no timeout means the 30-minute default; legacy session-timeout is read', () => {
        expect(failures(AosCxSessionTimeout, CX)).toEqual([]);
        expect(failures(AosCxSessionTimeout, `${CX}session-timeout 60\n`)).toHaveLength(1);
        expect(failures(AosCxSessionTimeout, `${CX}cli-session\n    timeout 45\n`)).toHaveLength(1);
    });

    test('ARU-L2-001: judged only with access ports; a missing global command is reported once', () => {
        expect(failures(AosCxDhcpSnooping, CX)).toEqual([]);
        const config = `${CX}vlan 10\nvlan 20\ninterface 1/1/2\n    vlan access 10\ninterface 1/1/3\n    vlan access 20\n`;
        const found = failures(AosCxDhcpSnooping, config);
        expect(found).toHaveLength(1);
        expect(found[0]?.absent).toBe(true);
    });

    test('ARU-L2-002: VLANs without "arp inspection" are info hints', () => {
        const config = `${CX}vlan 10\ninterface 1/1/2\n    vlan access 10\n`;
        expect(failures(AosCxArpInspection, config).map((r) => r.level)).toEqual(['info']);
    });

    test('ARU-L2-003: a port that authenticates clients with 802.1X needs no port security', () => {
        const config = `interface 1/1/2
    no shutdown
    vlan access 10
    aaa authentication port-access dot1x authenticator
        enable
`;
        expect(failures(AosCxPortSecurity, config)).toEqual([]);
    });

    test('ARU-STP-001: an unset mode is an info hint; rpvst is not judged', () => {
        expect(failures(AosCxMstpRegion, `${CX}spanning-tree\n`).map((r) => r.level)).toEqual(['info']);
        expect(failures(AosCxMstpRegion, `${CX}spanning-tree\nspanning-tree mode rpvst\n`)).toEqual([]);
    });

    test('ARU-STP-005: rate-limit counts as storm control; routed ports are not judged', () => {
        expect(failures(AosCxStormControl, 'interface 1/1/1\n    vlan trunk allowed 10\n    rate-limit multicast 5 percent\n')).toEqual([]);
        expect(failures(AosCxStormControl, 'interface 1/1/1\n    routing\n    ip address 10.0.0.1/31\n')).toEqual([]);
    });

    test('ARU-RTG-001: passive interfaces are skipped', () => {
        expect(failures(AosCxOspfAuth, 'interface vlan 10\n    ip ospf 1 area 0\n    ip ospf passive\n')).toEqual([]);
    });

    describe('ARU-RTG-001: the interface needs its own type, and a digest type its key', () => {
        const ospf = (...lines: string[]) => `interface 1/1/49\n    ip address 198.51.100.1/31\n    ip ospf 1 area 0.0.0.0\n${lines.map((l) => `    ${l}\n`).join('')}`;
        const judged = (config: string) => failures(AosCxOspfAuth, config).map((r) => [r.level, r.message]);
        const NONE = 'OSPF interface has no authentication configured. Enable message-digest or keychain authentication.';

        test('a digest type with its key, a key chain or a SHA key passes', () => {
            expect(judged(ospf('ip ospf authentication message-digest', 'ip ospf message-digest-key 1 md5 ciphertext AQBapQ=='))).toEqual([]);
            expect(judged(ospf('ip ospf authentication keychain', 'ip ospf keychain OSPF-KEYS'))).toEqual([]);
            expect(judged(ospf('ip ospf authentication hmac-sha-256', 'ip ospf sha-key 1 sha ciphertext AQBapQ=='))).toEqual([]);
        });

        test('a digest type without its key, or keychain without a chain, is reported (they passed before)', () => {
            expect(judged(ospf('ip ospf authentication message-digest'))).toEqual([
                ['warning', 'OSPF interface uses message-digest authentication but has no key. Add one with "ip ospf message-digest-key".'],
            ]);
            expect(judged(ospf('ip ospf authentication keychain'))).toEqual([
                ['warning', 'OSPF interface uses keychain authentication but names no key chain. Name one with "ip ospf keychain <name>".'],
            ]);
            expect(judged(ospf('ip ospf authentication hmac-sha-512'))).toEqual([
                ['warning', 'OSPF interface uses hmac-sha-512 authentication but has no key. Add one with "ip ospf sha-key".'],
            ]);
            // the key of another type does not count
            expect(judged(ospf('ip ospf authentication message-digest', 'ip ospf sha-key 1 sha ciphertext AQBapQ=='))).toHaveLength(1);
        });

        test('an area authentication line under router ospf is not counted (it passed before)', () => {
            const area = 'router ospf 1\n    area 0 authentication message-digest\ninterface vlan 10\n    ip ospf 1 area 0.0.0.0\n';
            expect(failures(AosCxOspfAuth, area).map((r) => r.message)).toEqual([
                'OSPF interface has no authentication type of its own. The "area 0.0.0.0 authentication" line under router ospf is not counted: the AOS-CX CLI guide documents the OSPFv2 type only on the interface. Enable message-digest or keychain authentication on the interface.',
            ]);
            // with the interface's own type and key it passes
            expect(failures(AosCxOspfAuth, `${area}    ip ospf authentication message-digest\n    ip ospf message-digest-key 1 md5 ciphertext AQBapQ==\n`)).toEqual([]);
            // an area line for another area does not change the message
            expect(judged(`router ospf 1\n    area 0.0.0.1 authentication message-digest\n${ospf()}`)).toEqual([['warning', NONE]]);
        });

        test('the last line wins: a "no" form removes the key, the chain or the type (they passed before)', () => {
            const chainGone = ['warning', 'OSPF interface uses keychain authentication but names no key chain. Name one with "ip ospf keychain <name>".'];
            expect(judged(ospf('ip ospf authentication keychain', 'ip ospf keychain K1', 'no ip ospf keychain'))).toEqual([chainGone]);
            expect(judged(ospf('ip ospf authentication keychain', 'ip ospf keychain K1', 'no ip ospf keychain K1'))).toEqual([chainGone]);
            expect(judged(ospf('ip ospf authentication keychain', 'no ip ospf keychain', 'ip ospf keychain K2'))).toEqual([]);
            expect(judged(ospf('ip ospf authentication message-digest', 'ip ospf message-digest-key 1 md5 ciphertext AQBapQ==', 'no ip ospf message-digest-key 1'))).toEqual([
                ['warning', 'OSPF interface uses message-digest authentication but has no key. Add one with "ip ospf message-digest-key".'],
            ]);
            // removing one of two keys leaves the other
            expect(judged(ospf('ip ospf authentication message-digest', 'ip ospf message-digest-key 1 md5 ciphertext AQBapQ==', 'ip ospf message-digest-key 2 md5 ciphertext AQBapQ==', 'no ip ospf message-digest-key 1'))).toEqual([]);
            expect(judged(ospf('ip ospf authentication hmac-sha-256', 'ip ospf sha-key 1 sha ciphertext AQBapQ==', 'no ip ospf sha-key 1'))).toEqual([
                ['warning', 'OSPF interface uses hmac-sha-256 authentication but has no key. Add one with "ip ospf sha-key".'],
            ]);
            // the type: the last line wins, and "no ip ospf authentication" removes it
            expect(judged(ospf('ip ospf authentication simple-text', 'ip ospf authentication keychain', 'ip ospf keychain K1'))).toEqual([]);
            expect(judged(ospf('ip ospf authentication keychain', 'ip ospf keychain K1', 'no ip ospf authentication'))).toEqual([['warning', NONE]]);
        });

        test('an area authentication line in the router of the interface VRF is named in the finding', () => {
            const vrfArea = 'router ospf 1 vrf RED\n    area 0 authentication message-digest\ninterface 1/1/50\n    vrf attach RED\n    ip ospf 1 area 0\n';
            expect(failures(AosCxOspfAuth, vrfArea).map((r) => r.message)).toEqual([
                'OSPF interface has no authentication type of its own. The "area 0 authentication" line under router ospf is not counted: the AOS-CX CLI guide documents the OSPFv2 type only on the interface. Enable message-digest or keychain authentication on the interface.',
            ]);
            // the router of another VRF, or of the default VRF, is not the interface's
            expect(failures(AosCxOspfAuth, vrfArea.replace('vrf attach RED', 'vrf attach BLUE')).map((r) => r.message)).toEqual([NONE]);
            expect(failures(AosCxOspfAuth, vrfArea.replace('router ospf 1 vrf RED', 'router ospf 1')).map((r) => r.message)).toEqual([NONE]);
        });

        test('no type, null, simple-text, and a key without a type are reported', () => {
            expect(judged(ospf())).toEqual([['warning', NONE]]);
            expect(judged(ospf('ip ospf authentication null', 'ip ospf message-digest-key 1 md5 ciphertext AQBapQ=='))).toEqual([['warning', NONE]]);
            expect(judged(ospf('ip ospf message-digest-key 1 md5 ciphertext AQBapQ=='))).toEqual([['warning', NONE]]);
            expect(judged(ospf('ip ospf authentication simple-text', 'ip ospf authentication-key ciphertext AQBapQ=='))).toEqual([
                ['warning', 'OSPF uses simple-text authentication, which sends the key in clear text. Use message-digest or keychain.'],
            ]);
        });
    });

    test('ARU-RTG-002: one finding per peer without a password', () => {
        const config = `router bgp 65000
    neighbor 10.0.0.1 remote-as 65001
    neighbor 10.0.0.2 remote-as 65002
    neighbor 10.0.0.2 password ciphertext AQBapQ==
    neighbor 10.0.0.3 remote-as 65003
`;
        expect(failures(AosCxBgpAuth, config).map((r) => r.message)).toEqual([
            'BGP neighbor 10.0.0.1 has no password configured.',
            'BGP neighbor 10.0.0.3 has no password configured.',
        ]);
    });

    test('ARU-MACSEC-001: without cipher-suite the default gcm-aes-xpn-256 is used', () => {
        expect(failures(AosCxMacsecCipher, 'macsec policy P1\n    mka key-server priority 10\n')).toEqual([]);
    });

    test('ARU-LOG-003: SNMP with no community uses the default "public"; explicit public is ARU-SEC-002\'s', () => {
        const absent = failures(AosCxSnmpv3Required, `${CX}snmp-server vrf mgmt\n`);
        expect(absent.map((r) => [r.level, r.absent])).toEqual([['error', true]]);
        expect(failures(AosCxSnmpv3Required, `${CX}snmp-server vrf mgmt\nsnmp-server community public\n`)).toEqual([]);
        expect(failures(AosCxSnmpv3Required, CX)).toEqual([]);
    });

    test('ARU-LOG-002: auth and priv are whole words, not substrings of the user name', () => {
        expect(failures(AosCxSnmpv3AuthPriv, 'snmpv3 user authpriv-svc\n')).toHaveLength(1);
    });
});

describe('Common: ARU-AAA-003 accounting with remote authentication', () => {
    test('AOS-Switch: remote login without server accounting is reported once', () => {
        const config = `hostname "SW1"
module 1 type j9729a
aaa authentication ssh login tacacs local
aaa authentication telnet login tacacs local
tacacs-server host 10.0.0.5 key "secret"
`;
        const found = failures(AaaAccountingEnabled, config, ArubaAOSSwitchSchema);
        expect(found.map((r) => r.nodeId)).toEqual(['aaa authentication ssh login tacacs local']);
        const ok = `${config}aaa accounting exec start-stop tacacs\n`;
        expect(failures(AaaAccountingEnabled, ok, ArubaAOSSwitchSchema)).toEqual([]);
    });

    test('local-only authentication is not judged; a Cisco IOS configuration gets no result', () => {
        expect(run(AaaAccountingEnabled, `${CX}aaa authentication limit-login-attempts 3 lockout-time 300\n`)).toEqual([]);
        const ios = 'hostname R1\naaa authentication login default group tacacs+ local\n';
        expect(run(AaaAccountingEnabled, ios, null)).toEqual([]);
    });
});

describe('AOS-Switch: ARU-HTTP-001 plaintext web management', () => {
    const SW = 'hostname "SW1"\nmodule 1 type j9729a\n';

    test('enabled by default: an absent setting fails once, marked absent', () => {
        const found = failures(HttpDisabled, SW, ArubaAOSSwitchSchema);
        expect(found).toHaveLength(1);
        expect(found[0]?.absent).toBe(true);
    });

    test('"no web-management" passes; an explicit "web-management" fails at its line', () => {
        expect(failures(HttpDisabled, `${SW}no web-management\n`, ArubaAOSSwitchSchema)).toEqual([]);
        const explicit = failures(HttpDisabled, `${SW}web-management\n`, ArubaAOSSwitchSchema);
        expect(explicit.map((r) => [r.nodeId, r.absent])).toEqual([['web-management', undefined]]);
    });

    test('not judged on AOS-CX or Cisco IOS configurations', () => {
        expect(run(HttpDisabled, CX)).toEqual([]);
        expect(run(HttpDisabled, 'hostname R1\nip http server\n', null)).toEqual([]);
    });

    test('is an AOS-Switch rule', () => {
        expect(allAosSwitchRules).toContain(HttpDisabled);
    });
});

describe('ARU-SEC-003 Telnet', () => {
    const SW = 'hostname "SW1"\nmodule 1 type j9729a\n';

    test('AOS-Switch: enabled by default, so an absent setting fails once, marked absent', () => {
        const found = failures(TelnetDisabled, SW, ArubaAOSSwitchSchema);
        expect(found).toHaveLength(1);
        expect(found[0]?.absent).toBe(true);
    });

    test('AOS-Switch: "no telnet-server" passes; an explicit "telnet-server" fails at its line', () => {
        expect(failures(TelnetDisabled, `${SW}no telnet-server\n`, ArubaAOSSwitchSchema)).toEqual([]);
        const explicit = failures(TelnetDisabled, `${SW}telnet-server\n`, ArubaAOSSwitchSchema);
        expect(explicit.map((r) => [r.nodeId, r.absent])).toEqual([['telnet-server', undefined]]);
    });

    test('AOS-CX and ArubaOS: off by default, so only an enabling line fails', () => {
        expect(failures(TelnetDisabled, CX)).toEqual([]);
        expect(failures(TelnetDisabled, `${CX}telnet server vrf mgmt\n`)).toHaveLength(1);
        expect(failures(TelnetDisabled, 'hostname "wlc"\n', ArubaWLCSchema)).toEqual([]);
    });

    test('not judged on an unrecognised configuration', () => {
        expect(run(TelnetDisabled, 'hostname R1\n', null)).toEqual([]);
    });
});

describe('ArubaOS WLC: ported rules', () => {
    const wlc = (rule: IRule, config: string) => failures(rule, config, ArubaWLCSchema);

    test('ARU-WLC-001: CPsec is on by default; only "no cpsec-enable" fails', () => {
        expect(wlc(WlcCpsecEnabled, 'control-plane-security\n!\n')).toEqual([]);
        expect(wlc(WlcCpsecEnabled, 'control-plane-security\n   cpsec-enable\n!\n')).toEqual([]);
        expect(wlc(WlcCpsecEnabled, 'control-plane-security\n   no cpsec-enable\n!\n')).toHaveLength(1);
    });

    test('ARU-WLC-004: reads access-list session|eth|mac, not "session-acl"', () => {
        expect(wlc(WlcUserRoleFirewall, 'user-role r1\n   access-list eth eth-acl\n!\n')).toEqual([]);
        expect(wlc(WlcUserRoleFirewall, 'user-role r1\n   session-acl foo\n!\n')).toHaveLength(1);
    });

    test('ARU-WLC-005: a virtual-AP listed twice is counted once', () => {
        const config = `ap-group "g"
   virtual-ap "a"
   virtual-ap "b"
   virtual-ap "c"
   virtual-ap "d"
   virtual-ap "a"
!
`;
        expect(wlc(WlcSsidLimit, config)).toEqual([]);
    });

    test('ARU-WIFI-001: open SSIDs are left to ARUWLC-WLAN-001; transition and OWE pass', () => {
        expect(wlc(WlcWpa3Enterprise, 'wlan ssid-profile "o"\n   essid "O"\n!\n')).toEqual([]);
        const enhancedOpen = 'wlan ssid-profile "o"\n   opmode enhanced-open\n!\n';
        expect(wlc(WlcWpa3Enterprise, enhancedOpen)).toEqual([]);
        const ast = new SchemaAwareParser({ vendor: ArubaWLCSchema }).parse(enhancedOpen);
        expect(WlcWpa3Enterprise.check(ast[0]!, { getAst: () => ast })).toMatchObject({
            passed: true,
            message: 'SSID profile "o" offers Enhanced Open (enhanced-open).',
        });
        expect(wlc(WlcWpa3Enterprise, 'wlan ssid-profile "t"\n   opmode wpa2-psk-aes,wpa3-sae-aes\n!\n')).toEqual([]);
        expect(wlc(WlcWpa3Enterprise, 'wlan ssid-profile "w"\n   opmode wpa-tkip\n!\n')).toHaveLength(1);
    });

    test('ARU-WIFI-001 and -002 evaluate the final opmode', () => {
        const config = (commands: string) => `wlan ssid-profile "o"\n   ${commands}\n!\n`;
        const upgraded = config('opmode wpa2-aes\n   opmode-transition\n   opmode wpa3-sae-aes');
        expect(wlc(WlcWpa3Enterprise, upgraded)).toEqual([]);
        expect(wlc(WlcWpa3SaePassphrase, upgraded)).toHaveLength(1);

        const replaced = config('opmode wpa3-sae-aes\n   opmode wpa2-aes');
        expect(wlc(WlcWpa3Enterprise, replaced)).toHaveLength(1);
        expect(wlc(WlcWpa3SaePassphrase, replaced)).toEqual([]);

        const reset = config('opmode wpa3-sae-aes\n   no opmode');
        expect(wlc(WlcWpa3Enterprise, reset)).toEqual([]);
        expect(wlc(WlcWpa3SaePassphrase, reset)).toEqual([]);
        const ast = new SchemaAwareParser({ vendor: ArubaWLCSchema }).parse(reset);
        expect(WlcWpa3Enterprise.check(ast[0]!, { getAst: () => ast })).toMatchObject({
            passed: true,
            message: 'SSID profile "o" has no explicit opmode. See ARUWLC-WLAN-001.',
        });
    });

    test('ARU-WIFI-002 judges only SAE profiles', () => {
        // not an SAE profile: silent, with or without a passphrase
        expect(wlc(WlcWpa3SaePassphrase, 'wlan ssid-profile "e"\n   opmode wpa2-aes\n!\n')).toEqual([]);
        expect(wlc(WlcWpa3SaePassphrase, 'wlan ssid-profile "p"\n   opmode wpa2-psk-aes\n!\n')).toEqual([]);
        expect(wlc(WlcWpa3SaePassphrase, 'wlan ssid-profile "o"\n   essid "O"\n!\n')).toEqual([]);
        // SAE offered alongside WPA2-PSK (transition) still needs the passphrase
        const transition = 'wlan ssid-profile "t"\n   opmode wpa2-psk-aes,wpa3-sae-aes\n!\n';
        expect(wlc(WlcWpa3SaePassphrase, transition)).toHaveLength(1);
        expect(wlc(WlcWpa3SaePassphrase, transition + 'wlan ssid-profile "t2"\n   opmode wpa3-sae-aes\n   wpa-passphrase a1b2c3d4e5\n!\n')).toHaveLength(1);
        // a passphrase statement with a value passes;
        const ok = 'wlan ssid-profile "s"\n   opmode wpa3-sae-aes\n   wpa-passphrase a1b2c3d4e5\n!\n';
        expect(wlc(WlcWpa3SaePassphrase, ok)).toEqual([]);
    });
});

describe('ArubaOS WLC: ARUWLC-AAA-002 RADIUS server profiles', () => {
    const judged = (config: string) =>
        failures(WlcRadiusKey, config, ArubaWLCSchema).map((r) => ({ level: r.level, line: r.loc?.startLine, message: r.message }));
    const NO_KEY = (name: string) => `RADIUS server "${name}" has no shared secret key.`;
    const NO_TRUST = (name: string) =>
        `RADIUS server "${name}" uses RadSec (enable-radsec) but names no trusted CA certificate (radsec-trusted-cacert-name) or server certificate (radsec-trusted-servercert-name), so the profile does not show how the server's identity is checked. Under RadSec the shared key does not authenticate the server.`;

    // The layout of the oxidized ArubaOS 8.10.0.7 sample (Aruba7210): profile
    // lines are not indented, and each profile ends with "!". Addresses and
    // names changed, secrets masked.
    const flat = (radius: string) => `version 8.10
hostname "wlc-01"
!
aaa authentication-server tacacs "tacacs1"
host "192.0.2.12"
key "********"
!
${radius}!
preemption
state-sync
!
`;

    test('a profile whose lines are not indented is read up to its "!" (device-written layout)', () => {
        expect(judged(flat('aaa authentication-server radius "radius1"\nhost "192.0.2.14"\nkey "********"\nnas-identifier "wlc-01"\nnas-ip 192.0.2.5\n'))).toEqual([]);
        expect(judged(flat('aaa authentication-server radius "radius1"\nhost "192.0.2.14"\nnas-ip 192.0.2.5\n'))).toEqual([
            { level: 'error', line: 7, message: NO_KEY('radius1') },
        ]);
    });

    test('the unindented run ends at "!", a blank line or a section', () => {
        expect(judged('aaa authentication-server radius "r1"\nhost "192.0.2.14"\n!\nkey "********"\n')).toHaveLength(1);
        expect(judged('aaa authentication-server radius "r1"\nhost "192.0.2.14"\n\nkey "********"\n')).toHaveLength(1);
        expect(judged('aaa authentication-server radius "r1"\naaa authentication-server radius "r2"\nkey "********"\n')).toEqual([
            { level: 'error', line: 0, message: NO_KEY('r1') },
        ]);
    });

    test('an unindented line with indented lines below it is taken with them, and the run goes on', () => {
        // the parser nests "key" under "host"; both were lost before
        expect(judged('aaa authentication-server radius "r2"\nhost 192.0.2.14\n   key abc\n!\n')).toEqual([]);
        expect(judged('aaa authentication-server radius "r2"\nnas-ip 192.0.2.5\n   timeout 5\nkey abc\n!\n')).toEqual([]);
        // a "#" comment line is a statement and does not end the run
        expect(judged('aaa authentication-server radius "r3"\nhost 192.0.2.14\n# note\nkey abc\n!\n')).toEqual([]);
        expect(judged('aaa authentication-server radius "r2"\nhost 192.0.2.14\n   timeout 5\n!\nkey abc\n')).toEqual([
            { level: 'error', line: 0, message: NO_KEY('r2') },
        ]);
    });

    test('the pass message names the server', () => {
        const passed = run(WlcRadiusKey, 'aaa authentication-server radius "rad1"\n   host 192.0.2.20\n   key ********\n!\n', ArubaWLCSchema);
        expect(passed.map((r) => [r.passed, r.message])).toEqual([[true, 'RADIUS server "rad1" has a shared secret key.']]);
    });

    test('a profile without RadSec is judged on its key line', () => {
        expect(judged('aaa authentication-server radius "rad1"\n   host 192.0.2.20\n   key ********\n!\n')).toEqual([]);
        expect(judged('aaa authentication-server radius "rad1"\n   host 192.0.2.20\n!\n')).toEqual([{ level: 'error', line: 0, message: NO_KEY('rad1') }]);
        // RadSec turned off again: back to the key
        expect(judged('aaa authentication-server radius "rad1"\n   enable-radsec\n   no enable-radsec\n   radsec-trusted-cacert-name CA1\n!\n')).toEqual([
            { level: 'error', line: 0, message: NO_KEY('rad1') },
        ]);
    });

    test('a RadSec profile is judged on its trusted CA or server certificate, not on its key', () => {
        const radsec = (...lines: string[]) => `aaa authentication-server radius "rs1"\n   host 192.0.2.30\n   enable-radsec\n${lines.map((l) => `   ${l}\n`).join('')}!\n`;
        expect(judged(radsec('radsec-trusted-cacert-name CA1'))).toEqual([]);
        expect(judged(radsec('radsec-trusted-servercert-name RADSEC-SERVER'))).toEqual([]);
        expect(judged(radsec('key ********', 'radsec-trusted-cacert-name CA1', 'radsec-client-cert WLC-CERT'))).toEqual([]);
        // a key and no trust setting: reported at info (it passed before)
        expect(judged(radsec('key ********'))).toEqual([{ level: 'info', line: 0, message: NO_TRUST('rs1') }]);
        expect(judged(radsec())).toEqual([{ level: 'info', line: 0, message: NO_TRUST('rs1') }]);
        // an empty name, or a setting removed again, is no trust setting
        expect(judged(radsec('radsec-trusted-cacert-name ""'))).toHaveLength(1);
        expect(judged(radsec('radsec-trusted-cacert-name CA1', 'no radsec-trusted-cacert-name'))).toHaveLength(1);
        // the unindented layout
        expect(judged('aaa authentication-server radius "rs1"\nhost 192.0.2.30\nenable-radsec\nradsec-trusted-cacert-name CA1\n!\n')).toEqual([]);
        expect(judged('aaa authentication-server radius "rs1"\nhost 192.0.2.30\nenable-radsec\nkey ********\n!\n')).toHaveLength(1);
    });
});

describe('ArubaOS WLC: ARUWLC-AAA-001 RADIUS server host', () => {
    const judged = (config: string) =>
        failures(WlcRadiusHost, config, ArubaWLCSchema).map((r) => ({ level: r.level, line: r.loc?.startLine, message: r.message }));
    const NO_HOST = (name: string) => `RADIUS server "${name}" has no host configured.`;
    // The layout of the oxidized ArubaOS 8.10.0.7 sample (Aruba7210), as in the ARUWLC-AAA-002 tests.
    const flat = (radius: string) => `version 8.10
hostname "wlc-01"
!
aaa authentication-server tacacs "tacacs1"
host "192.0.2.12"
key "********"
!
${radius}!
preemption
state-sync
!
`;

    test('a profile whose lines are not indented is read up to its "!" (device-written layout)', () => {
        // reported as "undefined" with no host before
        expect(judged(flat('aaa authentication-server radius "radius1"\nhost "192.0.2.14"\nkey "********"\nnas-identifier "wlc-01"\nnas-ip 192.0.2.5\n'))).toEqual([]);
        expect(judged(flat('aaa authentication-server radius "radius1"\nkey "********"\nnas-ip 192.0.2.5\n'))).toEqual([
            { level: 'error', line: 7, message: NO_HOST('radius1') },
        ]);
        // a host line after the closing "!" is not the profile's
        expect(judged('aaa authentication-server radius "r1"\nkey "********"\n!\nhost "192.0.2.14"\n')).toEqual([{ level: 'error', line: 0, message: NO_HOST('r1') }]);
    });

    test('an unindented line with indented lines below it is taken with them, and the run goes on', () => {
        // the parser nests "key" under "host"; the host was lost before
        expect(judged('aaa authentication-server radius "r2"\nhost 192.0.2.14\n   key abc\n!\n')).toEqual([]);
        expect(judged('aaa authentication-server radius "r2"\nkey abc\n   timeout 5\nhost 192.0.2.14\n!\n')).toEqual([]);
        expect(judged('aaa authentication-server radius "r2"\nnas-ip 192.0.2.5\n   host 192.0.2.14\n!\n')).toEqual([]);
    });

    test('indented profiles, the message names the server', () => {
        expect(judged('aaa authentication-server radius "rad1"\n   host 192.0.2.20\n   key ********\n!\n')).toEqual([]);
        expect(judged('aaa authentication-server radius "rad1"\n   key ********\n!\n')).toEqual([{ level: 'error', line: 0, message: NO_HOST('rad1') }]);
        expect(judged('aaa authentication-server radius "rad1"\n   host\n!\n')).toEqual([{ level: 'error', line: 0, message: NO_HOST('rad1') }]);
        expect(judged('aaa authentication-server radius "rad1"\n   host radius.example.com\n   no host\n!\n')).toEqual([{ level: 'error', line: 0, message: NO_HOST('rad1') }]);
        const passed = run(WlcRadiusHost, 'aaa authentication-server radius "rad1"\n   host Radius.Example.com\n!\n', ArubaWLCSchema);
        expect(passed.map((r) => [r.passed, r.message])).toEqual([[true, 'RADIUS server "rad1" has host "Radius.Example.com".']]);
    });
});

describe('Open rules: false-positive fixes from the ported rules', () => {
    test('AOSCX-ROUTE-002 accepts the AOS-CX "bgp router-id" statement', () => {
        expect(failures(AosCxBgpRouterId, 'router bgp 65000\n    bgp router-id 10.255.0.1\n')).toEqual([]);
        expect(failures(AosCxBgpRouterId, 'router bgp 65000\n    router-id 10.255.0.1\n')).toEqual([]);
        expect(failures(AosCxBgpRouterId, 'router bgp 65000\n    neighbor 10.0.0.1 remote-as 65001\n')).toHaveLength(1);
    });
});

describe('Common: ARU-RAD-001 / ARU-TAC-001 server keys', () => {
    const SW = 'hostname "SW1"\nmodule 1 type j9729a\n';

    test('AOS-CX: an inline ciphertext key on the host line is a key', () => {
        const config = `${CX}tacacs-server host 10.0.0.30 key ciphertext AQBapWJhY2RlZmdoaWprbG1ub3BxcnN0 vrf mgmt
radius-server host 10.0.0.20 key ciphertext AQBapXN0dXZ3eHl6YWJjZGVmZ2hpamts vrf mgmt
`;
        expect(failures(TacacsKeyConfigured, config)).toEqual([]);
        expect(failures(RadiusKeyConfigured, config)).toEqual([]);
    });

    test('AOS-Switch: an inline quoted key on the host line is a key', () => {
        const config = `${SW}tacacs-server host 10.0.0.5 key "secret"\nradius-server host 10.0.0.6 key "secret"\n`;
        expect(failures(TacacsKeyConfigured, config, ArubaAOSSwitchSchema)).toEqual([]);
        expect(failures(RadiusKeyConfigured, config, ArubaAOSSwitchSchema)).toEqual([]);
    });

    test('AOS-Switch: encrypted-key (encrypt-credentials) on the host line or globally is a key', () => {
        const inline = `${SW}tacacs-server host 10.0.0.5 encrypted-key "U2FsdGVk"\nradius-server host 10.0.0.6 encrypted-key "U2FsdGVk"\n`;
        expect(failures(TacacsKeyConfigured, inline, ArubaAOSSwitchSchema)).toEqual([]);
        expect(failures(RadiusKeyConfigured, inline, ArubaAOSSwitchSchema)).toEqual([]);
        const global = `${SW}radius-server host 10.0.0.6\nradius-server encrypted-key "U2FsdGVk"\n`;
        expect(failures(RadiusKeyConfigured, global, ArubaAOSSwitchSchema)).toEqual([]);
    });

    test('a global server key covers keyless hosts; settings lines are not servers', () => {
        const config = `${SW}tacacs-server host 10.0.0.5\ntacacs-server key secret\ntacacs-server timeout 5\n`;
        expect(failures(TacacsKeyConfigured, config, ArubaAOSSwitchSchema)).toEqual([]);
        const radius = `${CX}radius-server host 10.0.0.20 vrf mgmt\nradius-server key ciphertext AQBapXN0dXZ3\nradius-server timeout 5\n`;
        expect(failures(RadiusKeyConfigured, radius)).toEqual([]);
    });

    test('a global key in a snippet with no indented line covers every host', () => {
        // Unindented text nests the key line under the host line above it
        const tacacs = 'tacacs-server host 10.0.0.31 vrf mgmt\ntacacs-server host 10.0.0.32 vrf mgmt\ntacacs-server key ciphertext AQBapWJh\n';
        expect(failures(TacacsKeyConfigured, tacacs)).toEqual([]);
        const radius = 'radius-server host 10.0.0.21 vrf mgmt\nradius-server host 10.0.0.22 vrf mgmt\nradius-server key plaintext s3cret\n';
        expect(failures(RadiusKeyConfigured, radius)).toEqual([]);
        const keyless = 'tacacs-server host 10.0.0.31 vrf mgmt\ntacacs-server timeout 5\n';
        expect(failures(TacacsKeyConfigured, keyless)).toHaveLength(1);
    });

    test('a host with no key anywhere still fails, once, on the host line', () => {
        const config = `${CX}tacacs-server host 10.0.0.30 vrf mgmt\ntacacs-server timeout 5\n`;
        expect(failures(TacacsKeyConfigured, config).map((r) => r.nodeId)).toEqual(['tacacs-server host 10.0.0.30 vrf mgmt']);
        const radius = `${CX}radius-server host 10.0.0.20 vrf mgmt\nradius-server retries 3\n`;
        expect(failures(RadiusKeyConfigured, radius).map((r) => r.nodeId)).toEqual(['radius-server host 10.0.0.20 vrf mgmt']);
    });
});

describe('Whole-configuration Aruba checks (0.11 follow-ups)', () => {
    /** Platform markers (C9): every inline case starts with one. */
    const SW = 'module 1 type j9728a\n';
    const WLC = 'wlan ssid-profile "corp"\n';

    const SSH_CX = 'SSH server is not enabled on any VRF (no "ssh server vrf <vrf>"). Enable it on the management VRF.';
    const NTP = 'No NTP server is configured ("ntp server <address>").';
    const TIME = 'No time server is configured ("ntp server <address>" or "sntp server priority <n> <address>").';
    const LOG = 'No remote syslog server is configured ("logging <address>").';
    const AAA = 'Management logins use local accounts only; configure RADIUS or TACACS+ authentication.';

    /** One failed result: absent, at the first line, with this message and level. */
    const expectOneAbsent = (rule: IRule, config: string, vendor: VendorSchema, message: string, level: RuleResult['level']) => {
        const found = failures(rule, config, vendor);
        expect(found.map((r) => ({ id: r.ruleId, absent: r.absent, line: r.loc?.startLine, message: r.message, level: r.level }))).toEqual([
            { id: rule.id, absent: true, line: 0, message, level },
        ]);
    };

    /** At least one result and no failure. */
    const expectPasses = (rule: IRule, config: string, vendor: VendorSchema = ArubaAOSCXSchema) => {
        const results = run(rule, config, vendor);
        expect({ id: rule.id, results: results.length > 0, failed: results.filter((r) => !r.passed) }).toEqual({
            id: rule.id,
            results: true,
            failed: [],
        });
    };

    test('AOS-CX bare configuration: SSH, NTP, syslog and AAA are each reported once, marked absent', () => {
        const config = fixture('aruba/aoscx-bare.cfg');
        expectOneAbsent(SshEnabled, config, ArubaAOSCXSchema, SSH_CX, 'warning');
        expectOneAbsent(NtpConfigured, config, ArubaAOSCXSchema, NTP, 'warning');
        expectOneAbsent(LoggingConfigured, config, ArubaAOSCXSchema, LOG, 'warning');
        expectOneAbsent(AaaConfigured, config, ArubaAOSCXSchema, AAA, 'warning');
    });

    test('AOS-CX configured: SSH, NTP, syslog and AAA pass', () => {
        const config = fixture('aruba/aoscx-configured.cfg');
        for (const rule of [SshEnabled, NtpConfigured, LoggingConfigured, AaaConfigured]) expectPasses(rule, config);
    });

    test('AOS-CX: "no ssh server vrf mgmt" does not enable SSH', () => {
        const config = 'hostname core-sw1\nno ssh server vrf mgmt\ninterface mgmt\n';
        expectOneAbsent(SshEnabled, config, ArubaAOSCXSchema, SSH_CX, 'warning');
    });

    test('AOS-Switch bare configuration: SSH is on by default; time, syslog and AAA are reported', () => {
        const config = fixture('aruba/aosswitch-bare.cfg');
        expectPasses(AosSwitchSshEnabled, config, ArubaAOSSwitchSchema);
        expectOneAbsent(AosSwitchTimesync, config, ArubaAOSSwitchSchema, TIME, 'warning');
        expectOneAbsent(LoggingConfigured, config, ArubaAOSSwitchSchema, LOG, 'warning');
        expectOneAbsent(AaaConfigured, config, ArubaAOSSwitchSchema, AAA, 'warning');
        expect(run(SntpConfigured, config, ArubaAOSSwitchSchema)).toEqual([]);
        expect(run(NtpConfigured, config, ArubaAOSSwitchSchema)).toEqual([]);
    });

    test('AOS-Switch: "no ip ssh" fails at its line', () => {
        const config = `${fixture('aruba/aosswitch-bare.cfg')}no ip ssh\n`;
        const found = failures(AosSwitchSshEnabled, config, ArubaAOSSwitchSchema);
        expect(found.map((r) => ({ line: r.loc?.startLine, absent: r.absent, message: r.message, level: r.level }))).toEqual([
            {
                line: lineOf(config, 'no ip ssh'),
                absent: undefined,
                message: 'SSH server is disabled ("no ip ssh"). Enable it with "ip ssh" and disable Telnet.',
                level: 'error',
            },
        ]);
    });

    test('AOS-Switch: an NTP or SNTP server is a time server', () => {
        expectPasses(AosSwitchTimesync, `${SW}ntp server 192.0.2.1\n`, ArubaAOSSwitchSchema);
        expectPasses(AosSwitchTimesync, `${SW}sntp server priority 1 192.0.2.1\n`, ArubaAOSSwitchSchema);
    });

    test('AOS-Switch: SNTP from DHCP or broadcast, and TimeP, are time synchronization', () => {
        expectPasses(AosSwitchTimesync, `${SW}timesync sntp\nsntp dhcp\n`, ArubaAOSSwitchSchema);
        expectPasses(AosSwitchTimesync, `${SW}timesync sntp\nsntp broadcast\n`, ArubaAOSSwitchSchema);
        expectPasses(AosSwitchTimesync, `${SW}timesync timep\nip timep dhcp\n`, ArubaAOSSwitchSchema);
        expectPasses(AosSwitchTimesync, `${SW}ip timep manual 192.0.2.1\n`, ArubaAOSSwitchSchema);
    });

    test('AOS-Switch: NTP servers after "timesync ntp" are time servers', () => {
        // The parser nests the unindented lines after `timesync ntp` under it.
        expectPasses(AosSwitchTimesync, `${SW}timesync ntp\nntp unicast\nntp server 192.0.2.1 iburst\nntp enable\n`, ArubaAOSSwitchSchema);
    });

    test('AOS-Switch: an SNTP mode without "timesync sntp" is not time synchronization', () => {
        expectOneAbsent(AosSwitchTimesync, `${SW}sntp dhcp\n`, ArubaAOSSwitchSchema, TIME, 'warning');
        expectOneAbsent(AosSwitchTimesync, `${SW}timesync sntp\nsntp unicast\n`, ArubaAOSSwitchSchema, TIME, 'warning');
    });

    test('ArubaOS WLC bare configuration: NTP, syslog and AAA are reported; SSH is not judged', () => {
        const config = fixture('aruba/wlc-bare.cfg');
        expectOneAbsent(NtpConfigured, config, ArubaWLCSchema, NTP, 'warning');
        expectOneAbsent(LoggingConfigured, config, ArubaWLCSchema, LOG, 'warning');
        expectOneAbsent(AaaConfigured, config, ArubaWLCSchema, AAA, 'warning');
        expect(ruleAppliesToVendor(SshEnabled, 'aruba-wlc')).toBe(false);
    });

    test('a fragment with no platform marker gets no result', () => {
        const rules = [SshEnabled, NtpConfigured, SntpConfigured, LoggingConfigured, AaaConfigured, AosSwitchSshEnabled, AosSwitchTimesync];
        for (const rule of rules) expect({ id: rule.id, results: run(rule, 'ntp server 192.0.2.1\n') }).toEqual({ id: rule.id, results: [] });
    });

    test('ARU-NTP-002: SNTP servers need "timesync sntp" and "sntp unicast"; no SNTP server, no result', () => {
        const alone = `${SW}sntp server priority 1 192.0.2.1\n`;
        const found = failures(SntpConfigured, alone, ArubaAOSSwitchSchema);
        expect(found.map((r) => ({ line: r.loc?.startLine, absent: r.absent, message: r.message, level: r.level }))).toEqual([
            {
                line: lineOf(alone, 'sntp server'),
                absent: undefined,
                message: 'SNTP servers are configured but not used: add "timesync sntp" and "sntp unicast".',
                level: 'warning',
            },
        ]);
        expect(failures(SntpConfigured, `${alone}timesync sntp\n`, ArubaAOSSwitchSchema)).toHaveLength(1);
        expectPasses(SntpConfigured, `${alone}timesync sntp\nsntp unicast\n`, ArubaAOSSwitchSchema);
        expect(run(SntpConfigured, `${SW}ntp server 192.0.2.1\n`, ArubaAOSSwitchSchema)).toEqual([]);
    });

    test('AOSSW-TIME-001 and ARU-NTP-002 read `sntp server <address>` without priority', () => {
        const legacy = `${SW}timesync sntp\nsntp unicast\nsntp server 10.1.1.5\n`;
        expectPasses(AosSwitchTimesync, legacy, ArubaAOSSwitchSchema);
        expectPasses(SntpConfigured, legacy, ArubaAOSSwitchSchema);
        const alone = `${SW}sntp server 10.1.1.5\n`;
        expect(failures(AosSwitchTimesync, alone, ArubaAOSSwitchSchema)).toEqual([]);
        expect(failures(SntpConfigured, alone, ArubaAOSSwitchSchema).map((r) => r.loc?.startLine)).toEqual([lineOf(alone, 'sntp server')]);
        expect(failures(SntpConfigured, `${alone}timesync sntp\n`, ArubaAOSSwitchSchema)).toHaveLength(1);
        // `sntp server priority` with no address is not a server.
        expect(failures(AosSwitchTimesync, `${SW}sntp server priority 1\n`, ArubaAOSSwitchSchema)).toHaveLength(1);
    });

    test('ARU-LOG-001: a logging destination is an address or a dotted name', () => {
        expect(failures(LoggingConfigured, `${CX}logging facility local5\n`)).toHaveLength(1);
        expectPasses(LoggingConfigured, `${CX}logging 192.0.2.10\n`);
        expectPasses(LoggingConfigured, `${CX}logging 2001:db8::1\n`);
        expectPasses(LoggingConfigured, `${CX}logging syslog.example.com vrf mgmt\n`);
    });

    test('ARU-AAA-001: local-only logins fail; a RADIUS or TACACS+ method or a WLC server group passes', () => {
        expect(failures(AaaConfigured, `${CX}aaa authentication login default local\n`)).toHaveLength(1);
        expectPasses(AaaConfigured, `${CX}aaa authentication login default group tacacs local\n`);
        expectPasses(AaaConfigured, `${SW}aaa authentication ssh login tacacs local\n`, ArubaAOSSwitchSchema);
        expectPasses(AaaConfigured, `${WLC}aaa authentication mgmt\n   server-group "corp"\n   enable\n`, ArubaWLCSchema);
        expect(failures(AaaConfigured, `${WLC}aaa authentication mgmt\n   enable\n`, ArubaWLCSchema)).toHaveLength(1);
    });
});
