// Aruba rules ported from the former commercial set (decision 0001 S3b):
// corrections made while porting (paths, AOS-CX defaults, absent settings).
// Fail/pass fixtures for every rule are in fixture-coverage.test.ts.

import { describe, expect, test } from 'bun:test';
import { ArubaAOSCXSchema, ArubaAOSSwitchSchema, ArubaWLCSchema, RuleEngine, SchemaAwareParser } from '@sentriflow/core';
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
    AosCxBgpRouterId,
    HttpDisabled,
    RadiusKeyConfigured,
    TacacsKeyConfigured,
    TelnetDisabled,
    WlcCpsecEnabled,
    WlcSsidLimit,
    WlcUserRoleFirewall,
    WlcWpa3Enterprise,
    WlcWpa3SaePassphrase,
    allAosCxRules,
    allAosSwitchRules,
} from '../src/aruba';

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

    test('ARU-RTG-001: passive interfaces are skipped; area "0" matches "0.0.0.0"', () => {
        expect(failures(AosCxOspfAuth, 'interface vlan 10\n    ip ospf 1 area 0\n    ip ospf passive\n')).toEqual([]);
        const area = 'router ospf 1\n    area 0 authentication message-digest\ninterface vlan 10\n    ip ospf 1 area 0.0.0.0\n';
        expect(failures(AosCxOspfAuth, area)).toEqual([]);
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
        expect(wlc(WlcWpa3Enterprise, 'wlan ssid-profile "o"\n   opmode enhanced-open\n!\n')).toEqual([]);
        expect(wlc(WlcWpa3Enterprise, 'wlan ssid-profile "t"\n   opmode wpa2-psk-aes,wpa3-sae-aes\n!\n')).toEqual([]);
        expect(wlc(WlcWpa3Enterprise, 'wlan ssid-profile "w"\n   opmode wpa-tkip\n!\n')).toHaveLength(1);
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

describe('Open rules: false-positive fixes folded in from the former commercial set', () => {
    test('AOSCX-ROUTE-002 accepts the AOS-CX "bgp router-id" statement', () => {
        expect(failures(AosCxBgpRouterId, 'router bgp 65000\n    bgp router-id 10.255.0.1\n')).toEqual([]);
        expect(failures(AosCxBgpRouterId, 'router bgp 65000\n    router-id 10.255.0.1\n')).toEqual([]);
        expect(failures(AosCxBgpRouterId, 'router bgp 65000\n    neighbor 10.0.0.1 remote-as 65001\n')).toHaveLength(1);
    });
});

describe('Common: ARU-RAD-001 / ARU-TAC-001 server keys (gecko#43)', () => {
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
