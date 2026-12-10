// Secret storage rules: one rule per vendor reports secrets kept
// in plain text (error) or in a reversible encoding where a stronger form
// exists (warning), one finding per line, without echoing the secret.

import { describe, expect, test } from 'bun:test';
import {
    AristaEOSSchema,
    ArubaAOSSwitchSchema,
    CiscoIOSSchema,
    CiscoNXOSSchema,
    CumulusLinuxSchema,
    ExtremeEXOSSchema,
    ExtremeVOSSSchema,
    FortinetFortiGateSchema,
    HuaweiVRPSchema,
    JuniperJunOSSchema,
    MikroTikRouterOSSchema,
    NokiaSROSSchema,
    PaloAltoPANOSSchema,
    RuleEngine,
    scan,
    SchemaAwareParser,
    VyOSSchema,
    ArubaAOSCXSchema,
} from '@sentriflow/core';
import type { ConfigNode, Context, IRule, RuleResult, VendorSchema } from '@sentriflow/core';
import { CiscoSecretStorage, NxosSecretStorage, allCiscoRules } from '../src/cisco/ios-rules';
import { isPlaceholderSecret, maskSecretLine, maskSecretParams, maskSecretText, NUMBER, quotedOwnWords, SECRET_MASK, secretValueEnd } from '../src/common/secret-storage';
import { maskedOwnLine, maskedPath } from '../src/common/secret-storage';
import { JunosSecretStorage } from '../src/juniper/junos-rules';
import { HuaweiSecretStorage } from '../src/huawei/vrp-rules';
import { NokiaSecretStorage } from '../src/nokia/sros-rules';
import { AosSwitchSecretStorage } from '../src/aruba/aosswitch-rules';
import { CumulusSecretEncryption, CumulusSnmpDefaultCommunity } from '../src/cumulus/cumulus-rules';
import { VyosNoPlaintextPassword } from '../src/vyos/vyos-rules';
import { RadiusKeyConfigured } from '../src/aruba/common-rules';
import { EosSecretStorage } from '../src/arista/eos-rules';
import { allRules, getRulesByVendor } from '../src/index';
import { braceAstToSet } from '../../core/test/helpers/brace-to-set';

const run = (rule: IRule, config: string, vendor?: VendorSchema): RuleResult[] =>
    new RuleEngine()
        .run((vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(config), [rule])
        .filter((r) => r.ruleId === rule.id);

const failures = (rule: IRule, config: string, vendor?: VendorSchema) =>
    run(rule, config, vendor)
        .filter((r) => !r.passed)
        .map((r) => ({ line: r.loc?.startLine, level: r.level, nodeId: r.nodeId }));

/** Every failed result must leave the secret out of its message and nodeId. */
const expectNoLeak = (results: RuleResult[], secrets: string[]) => {
    for (const r of results) {
        for (const s of secrets) {
            expect(r.message).not.toContain(s);
            expect(r.nodeId).not.toContain(s);
        }
    }
};

describe('secret masking helpers', () => {
    test('maskSecretParams masks from the value to the end of the line and quotes spaced values', () => {
        expect(maskSecretParams(['tacacs-server', 'key', '7', '0822455D0A16'], 3)).toBe(`tacacs-server key 7 ${SECRET_MASK}`);
        expect(maskSecretParams(['crypto', 'isakmp', 'key', 'cisco123', 'address', '10.1.1.1'], 3)).toBe(`crypto isakmp key ${SECRET_MASK}`);
        expect(maskSecretParams(['group', 'my group', 'secret', 'x'], 3)).toBe(`group "my group" secret ${SECRET_MASK}`);
    });

    test('placeholders and template variables are not secrets', () => {
        for (const v of ['<RADIUS_SECRET>', '<secret hidden>', '{{ tacacs_key }}', '${KEY}', '$TACACS_KEY', '******', 'XXXXXX', 'REDACTED', '']) {
            expect(isPlaceholderSecret(v)).toBe(true);
        }
        for (const v of ['cisco123', '$9$abc', '$8$aes256-gcm$x', 'secret', 'xyz']) {
            expect(isPlaceholderSecret(v)).toBe(false);
        }
    });
});

describe('CISCO-SEC-001 (Cisco IOS / IOS XE)', () => {
    const rule = CiscoSecretStorage;

    test('plain-text keys are errors, type 7 keys are warnings, type 6 keys pass', () => {
        const config = `service password-encryption
tacacs-server key cisco
tacacs-server key 7 0822455D0A16
radius-server host 10.0.0.5 auth-port 1812 acct-port 1813 key 0 radkey1
radius server R1
 address ipv4 10.0.0.1 auth-port 1812 acct-port 1813
 key 6 FLgBaJHXdYY_AUHbDQfmgYAeBWAEE
tacacs server T1
 address ipv4 10.0.0.2
 key 7 070C285F4D06
`;
        expect(failures(rule, config)).toEqual([
            { line: 1, level: 'error', nodeId: 'tacacs-server key ****' },
            { line: 2, level: 'warning', nodeId: 'tacacs-server key 7 ****' },
            { line: 3, level: 'error', nodeId: 'radius-server host 10.0.0.5 auth-port 1812 acct-port 1813 key 0 ****' },
            { line: 9, level: 'warning', nodeId: 'key 7 ****' },
        ]);
    });

    test('IKE pre-shared keys in plain text are errors even with service password-encryption', () => {
        const config = `service password-encryption
crypto isakmp key cisco123 address 10.1.1.1
crypto isakmp key 6 FLgBaJHXdYY_Vcd address 10.0.0.2
crypto keyring KR
 pre-shared-key address 10.2.2.2 key psk-two
crypto ikev2 keyring KR2
 peer P1
  address 10.3.3.3
  pre-shared-key local psk-three
  pre-shared-key remote 6 FLgBaJHXdYY
crypto ikev2 profile PROF
 authentication local pre-share key 0 psk-four
`;
        const results = run(rule, config);
        expect(failures(rule, config)).toEqual([
            { line: 1, level: 'error', nodeId: 'crypto isakmp key ****' },
            { line: 4, level: 'error', nodeId: 'pre-shared-key address 10.2.2.2 key ****' },
            { line: 8, level: 'error', nodeId: 'pre-shared-key local ****' },
            { line: 11, level: 'error', nodeId: 'authentication local pre-share key 0 ****' },
        ]);
        expect(results.find((r) => r.loc?.startLine === 1)?.message).toContain('does not cover pre-shared keys');
        expectNoLeak(results, ['cisco123', 'psk-two', 'psk-three', 'psk-four']);
    });

    test('NTP keys carry their type last', () => {
        expect(failures(rule, 'ntp authentication-key 1 md5 0822455D0A16 7\n')).toEqual([
            { line: 0, level: 'warning', nodeId: 'ntp authentication-key 1 md5 ****' },
        ]);
        expect(failures(rule, 'ntp authentication-key 2 md5 ntpsecret\n')).toEqual([
            { line: 0, level: 'error', nodeId: 'ntp authentication-key 2 md5 ****' },
        ]);
        expect(failures(rule, 'ntp authentication-key 3 sha1 FLgBaJHXdYY 6\n')).toEqual([]);
    });

    test('BGP, OSPF and IS-IS keys point at a key chain', () => {
        const config = `interface GigabitEthernet1
 ip ospf message-digest-key 1 md5 7 0822455D0A16
 ip ospf authentication-key ospfplain
 isis password isispw level-1
router isis CORE
 area-password areapw authenticate snp validate
router ospf 1
 area 1 virtual-link 2.2.2.2 message-digest-key 1 md5 vlinkpw
router bgp 65000
 neighbor 192.0.2.1 password bgp secret
 address-family ipv4 vrf RED
  neighbor 192.0.2.2 password 7 0822455D0A16
key chain KC
 key 1
  key-string 7 0822455D0A16
 key 2
  key-string 6 FLgBaJHXdYY
`;
        const results = run(rule, config);
        expect(failures(rule, config)).toEqual([
            { line: 1, level: 'warning', nodeId: 'ip ospf message-digest-key 1 md5 7 ****' },
            { line: 2, level: 'error', nodeId: 'ip ospf authentication-key ****' },
            { line: 3, level: 'error', nodeId: 'isis password ****' },
            { line: 5, level: 'error', nodeId: 'area-password ****' },
            { line: 7, level: 'error', nodeId: 'area 1 virtual-link 2.2.2.2 message-digest-key 1 md5 ****' },
            { line: 9, level: 'error', nodeId: 'neighbor 192.0.2.1 password ****' },
            { line: 11, level: 'warning', nodeId: 'neighbor 192.0.2.2 password 7 ****' },
            { line: 14, level: 'warning', nodeId: 'key-string 7 ****' },
        ]);
        expect(results.find((r) => r.loc?.startLine === 11)?.message).toContain('key chain');
        expectNoLeak(results, ['ospfplain', 'isispw', 'areapw', 'vlinkpw', 'bgp secret']);
    });

    test('the missing "password encryption aes" is named only when the file is complete', () => {
        const without = run(rule, 'tacacs-server key 7 0822455D0A16\n');
        expect(without[0]?.message).toContain('no "password encryption aes"');
        const withAes = run(rule, 'key config-key password-encrypt\npassword encryption aes\ntacacs-server key 7 0822455D0A16\n');
        expect(withAes.filter((r) => !r.passed)[0]?.message).not.toContain('no "password encryption aes"');
    });

    test('lines owned by other rules, SNMP communities and placeholders are not reported', () => {
        const config = `enable password cisco
username admin password 0 cisco
line vty 0 4
 password cisco
snmp-server community public RO
tacacs-server key <removed>
radius-server key {{ radius_key }}
ppp chap password 7 0822455D0A16
`;
        const results = run(rule, config);
        expect(results.filter((r) => !r.passed)).toEqual([]);
        expect(results).toHaveLength(1);
        expect(results[0]?.passed).toBe(true);
    });

    test('other client passwords: plain text is an error, type 7 is not judged', () => {
        expect(failures(rule, 'interface Serial0\n ppp chap password chappw\nip ftp password 7 0822455D0A16\n')).toEqual([
            { line: 1, level: 'error', nodeId: 'ppp chap password ****' },
        ]);
    });

    test('applies to Cisco IOS only', () => {
        expect(rule.vendor).toBe('cisco-ios');
        expect(allCiscoRules).toContain(rule);
        expect(allRules).toContain(rule);
    });
});

describe('CISCO-SEC-001: corpus forms', () => {
    test('RADIUS dynamic-author keys are judged like other AAA keys', () => {
        const config = `aaa server radius dynamic-author
 client 10.10.10.10 server-key coaplain
 client 10.10.20.20 server-key 7 0822455D0A16
`;
        expect(failures(CiscoSecretStorage, config)).toEqual([
            { line: 1, level: 'error', nodeId: 'client 10.10.10.10 server-key ****' },
            { line: 2, level: 'warning', nodeId: 'client 10.10.20.20 server-key 7 ****' },
        ]);
    });

    test('a sanitised type 7 value is still type 7; a sanitised untyped value is not judged', () => {
        const config = `tacacs-server key 7 <removed>
tacacs-server host 10.0.0.1 key <secret hidden>
`;
        expect(failures(CiscoSecretStorage, config)).toEqual([{ line: 0, level: 'warning', nodeId: 'tacacs-server key 7 ****' }]);
    });
});

describe('CISCO-SEC-002 (Cisco NX-OS)', () => {
    const rule = NxosSecretStorage;

    test('key 0 is an error, key 7 a warning, key 6 passes', () => {
        const config = `tacacs-server key 7 "0822455D0A16"
tacacs-server host 10.0.0.1 key 0 "plainkey" port 49
radius-server host 10.0.0.2 key 6 "FLgBaJHXdYY" authentication accounting
radius-server host 10.0.0.3 key rawkey
`;
        const results = run(rule, config);
        expect(failures(rule, config)).toEqual([
            { line: 0, level: 'warning', nodeId: 'tacacs-server key 7 ****' },
            { line: 1, level: 'error', nodeId: 'tacacs-server host 10.0.0.1 key 0 ****' },
            { line: 3, level: 'error', nodeId: 'radius-server host 10.0.0.3 key ****' },
        ]);
        expect(results[0]?.message).toContain('feature password encryption aes');
        expectNoLeak(results, ['plainkey', 'rawkey', '0822455D0A16']);
    });

    test('BGP type 3/7 passwords have no stronger form on NX-OS and are not judged', () => {
        const config = 'router bgp 65000\n  neighbor 10.1.1.1\n    password 3 5b4e2a9e0c\n';
        expect(failures(rule, config)).toEqual([]);
    });

    test('applies to NX-OS only', () => {
        expect(rule.vendor).toBe('cisco-nxos');
    });
});

describe('JUN-SEC-002 (Junos)', () => {
    const rule = JunosSecretStorage;
    const obfuscated = `system {
    radius-server {
        10.0.0.1 {
            secret "$9$abcdefgh"; ## SECRET-DATA
        }
    }
    ntp {
        authentication-key 1 type md5 value "$9$ijklmnop"; ## SECRET-DATA
    }
}
protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "$9$qrstuvwx"; ## SECRET-DATA
                }
            }
        }
    }
    bgp {
        group EBGP {
            authentication-key "$9$yzABCDEF"; ## SECRET-DATA
            authentication-key-chain KC;
        }
    }
}`;

    test('$9$ secrets without a master password give one warning for the file', () => {
        const results = run(rule, obfuscated, JuniperJunOSSchema);
        const failed = results.filter((r) => !r.passed);
        expect(failed).toHaveLength(1);
        expect(failed[0]?.level).toBe('warning');
        expect(failed[0]?.loc?.startLine).toBe(3);
        expect(failed[0]?.message).toContain('4 secrets are stored as $9$');
        expect(failed[0]?.message).toContain('"system radius-server 10.0.0.1 secret ****"');
        expect(failed[0]?.message).toContain('and 1 more');
        expectNoLeak(results, ['$9$abcdefgh', '$9$ijklmnop', '$9$qrstuvwx', '$9$yzABCDEF']);
    });

    test('a master password or $8$ secrets suppress the $9$ warning', () => {
        const withMaster = obfuscated.replace('system {', 'system {\n    master-password {\n        pseudorandom-function hmac-sha2-256;\n    }');
        expect(failures(rule, withMaster, JuniperJunOSSchema)).toEqual([]);
        const with8 = obfuscated.replace('"$9$abcdefgh"', '"$8$aes256-gcm$hmac-sha2-256$100$abc$def$ghi$jkl"');
        expect(failures(rule, with8, JuniperJunOSSchema)).toEqual([]);
    });

    test('plain-text secrets are errors, one per line, in brace and set form', () => {
        const config = `system {
    tacplus-server {
        10.0.0.2 {
            secret "tacacs plain";
        }
    }
}
security {
    ike {
        policy P1 {
            pre-shared-key ascii-text "psk-plain";
        }
    }
    authentication-key-chains {
        key-chain KC {
            key 0 {
                secret "$8$aes256-gcm$x";
                start-time "2020-1-1.00:00:00 +0000";
            }
        }
    }
}
protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/1.0 {
                authentication {
                    md5 1 key "ospf-plain";
                }
            }
        }
    }
}`;
        const brace = failures(rule, config, JuniperJunOSSchema);
        expect(brace).toEqual([
            { line: 3, level: 'error', nodeId: 'system tacplus-server 10.0.0.2 secret ****' },
            { line: 10, level: 'error', nodeId: 'security ike policy P1 pre-shared-key ascii-text ****' },
            { line: 27, level: 'error', nodeId: 'protocols ospf area 0.0.0.0 interface ge-0/0/1.0 authentication md5 1 key ****' },
        ]);
        const setConfig = braceAstToSet(new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(config), { expandLists: true });
        expect(failures(rule, setConfig, JuniperJunOSSchema).map((f) => f.nodeId)).toEqual(brace.map((f) => f.nodeId));
        expectNoLeak(run(rule, config, JuniperJunOSSchema), ['tacacs plain', 'psk-plain', 'ospf-plain']);
    });

    test('NTP keys without a type, flag lists and censored values', () => {
        const config = `set system ntp authentication-key 1 value "$9$secret1"
set system ntp authentication-key 2 value ntpplain
set system login class backup-class permissions [ secret trace view ]
set system tacplus-server 2.3.4.5 secret "%CENSORED%"
`;
        const results = run(rule, config, JuniperJunOSSchema);
        expect(failures(rule, config, JuniperJunOSSchema)).toEqual([
            { line: 1, level: 'error', nodeId: 'system ntp authentication-key 2 value ****' },
            { line: 0, level: 'warning', nodeId: 'system ntp authentication-key 1 value ****' },
        ]);
        expectNoLeak(results, ['$9$secret1', 'ntpplain']);
    });

    test('hashes, key-chain names and placeholders are not secrets', () => {
        const config = `system {
    root-authentication {
        encrypted-password "$6$abc$def";
    }
    radius-server {
        10.0.0.3 {
            secret "<RADIUS_SECRET>";
        }
    }
}
protocols {
    bgp {
        group G {
            authentication-key-chain BGP-KC;
        }
    }
}`;
        const results = run(rule, config, JuniperJunOSSchema);
        expect(results).toHaveLength(1);
        expect(results[0]?.passed).toBe(true);
    });
});

describe('HUAWEI-SEC-001 (Huawei VRP)', () => {
    const rule = HuaweiSecretStorage;

    test('"simple" and "plain" keys are errors; cipher keys pass', () => {
        const config = `bgp 100
 peer 10.1.1.1 password simple bgpplain
 peer 10.1.1.2 password cipher %^%#abcdef%^%#
ospf 1
 area 0.0.0.0
  authentication-mode md5 1 plain ospfplain
interface GigabitEthernet0/0/1
 isis authentication-mode md5 plain isisplain
 ospf authentication-mode hmac-sha256 2 cipher %^%#xyz%^%#
radius-server template RT
 radius-server shared-key simple radplain
ike peer P1
 pre-shared-key simple pskplain
ntp-service authentication-keyid 1 authentication-mode md5 plain ntpplain
super password level 15 simple superplain
user-interface vty 0 4
 set authentication password simple vtyplain
`;
        const results = run(rule, config, HuaweiVRPSchema);
        expect(failures(rule, config, HuaweiVRPSchema)).toEqual([
            { line: 1, level: 'error', nodeId: 'peer 10.1.1.1 password simple ****' },
            { line: 5, level: 'error', nodeId: 'authentication-mode md5 1 plain ****' },
            { line: 7, level: 'error', nodeId: 'isis authentication-mode md5 plain ****' },
            { line: 10, level: 'error', nodeId: 'radius-server shared-key simple ****' },
            { line: 12, level: 'error', nodeId: 'pre-shared-key simple ****' },
            { line: 13, level: 'error', nodeId: 'ntp-service authentication-keyid 1 authentication-mode md5 plain ****' },
            { line: 14, level: 'error', nodeId: 'super password level 15 simple ****' },
            { line: 16, level: 'error', nodeId: 'set authentication password simple ****' },
        ]);
        expectNoLeak(results, ['bgpplain', 'ospfplain', 'isisplain', 'radplain', 'pskplain', 'ntpplain', 'superplain', 'vtyplain']);
    });

    test('SNMP communities without cipher and reversible local-user passwords are warnings', () => {
        const config = `snmp-agent community read public-ro
snmp-agent community write cipher %^%#abc%^%#
snmp-agent community complexity-check disable
aaa
 local-user admin password cipher %$%$K8m.Nt84DZ%$%$
 local-user ops password irreversible-cipher $1a$abc$
`;
        expect(failures(rule, config, HuaweiVRPSchema)).toEqual([
            { line: 0, level: 'warning', nodeId: 'snmp-agent community read ****' },
            { line: 4, level: 'warning', nodeId: 'local-user admin password cipher ****' },
        ]);
    });

    test('lines owned by HUAWEI-AAA-001 / HUAWEI-AAA-003 and auth modes are not reported', () => {
        const config = `aaa
 local-user admin password simple admin123
hwtacacs-server template HT
 hwtacacs-server shared-key simple tacplain
user-interface vty 0 4
 authentication-mode aaa
`;
        expect(failures(rule, config, HuaweiVRPSchema)).toEqual([]);
    });
});

describe('NOKIA-SEC-003 (Nokia SR OS)', () => {
    const rule = NokiaSecretStorage;

    test('classic CLI: a value without hash/hash2/custom is an error', () => {
        const config = `configure
    router
        bgp
            group "EBGP"
                authentication-key "bgpplain"
                neighbor 192.0.2.1
                    authentication-key "Kd8sh2xY" hash2
                exit
            exit
        exit
    exit
    system
        security
            radius
                server 1 address 10.0.0.1 secret "radplain"
                server 2 address 10.0.0.2 secret "abcd" hash
            exit
        exit
        time
            ntp
                authentication-key 1 key "ntpplain" type message-digest
            exit
        exit
    exit
exit`;
        const results = run(rule, config, NokiaSROSSchema);
        expect(failures(rule, config, NokiaSROSSchema)).toEqual([
            { line: 4, level: 'error', nodeId: 'router bgp group EBGP authentication-key ****' },
            { line: 14, level: 'error', nodeId: 'system security radius server 1 address 10.0.0.1 secret ****' },
            { line: 20, level: 'error', nodeId: 'system time ntp authentication-key 1 key ****' },
        ]);
        expectNoLeak(results, ['bgpplain', 'radplain', 'ntpplain']);
    });

    test('MD-CLI: the suffix sits inside the quotes; user password hashes are not judged', () => {
        const config = `configure {
    system {
        security {
            aaa {
                remote-servers {
                    tacplus {
                        server 1 {
                            address 10.0.0.1
                            secret "tacplain"
                        }
                        server 2 {
                            address 10.0.0.2
                            secret "G08OmFGXGZjnMgeFRMlrNp8Odc0s hash2"
                        }
                    }
                }
            }
            user-params {
                local-user {
                    user "admin" {
                        password "$2y$10$TQrZlpBDra86.qoexZUzQe"
                    }
                }
            }
        }
    }
}`;
        expect(failures(rule, config, NokiaSROSSchema)).toEqual([
            { line: 8, level: 'error', nodeId: 'system security aaa remote-servers tacplus server 1 secret ****' },
        ]);
    });

    test('a cleartext write algorithm is an error', () => {
        const config = `configure {
    system {
        security {
            hash-control {
                management-interface {
                    md-cli {
                        write-algorithm cleartext
                    }
                }
            }
        }
    }
}`;
        expect(failures(rule, config, NokiaSROSSchema)).toEqual([
            { line: 6, level: 'error', nodeId: 'write-algorithm cleartext' },
        ]);
    });
});

describe('AOSSW-SEC-004 (Aruba AOS-Switch)', () => {
    const rule = AosSwitchSecretStorage;

    test('a leading comment preserves the reported global password path on a bare tree', () => {
        const text = ['hostname example-device', 'password operator user-name "example-user" plaintext "example-source-marker"'].join('\n');
        const control = run(rule, text, ArubaAOSSwitchSchema);
        const results = run(rule, '; sample\n' + text, ArubaAOSSwitchSchema);
        expect(results).toHaveLength(1);
        expect(results[0]?.loc?.startLine).toBe(2);
        expect(results[0]?.nodeId).toBe('password operator user-name example-user plaintext ****');
        expect(results[0]?.message).toBe(control[0]?.message);
        expectNoLeak(results, ['example-source-marker']);
    });

    test('include-credentials without encrypt-credentials shows plain-text credentials', () => {
        const config = `hostname "sw1"
include-credentials
password manager user-name "manager" sha256 "aaaaaaaaaaaaaaaa"
password operator user-name "operator" plaintext "opplain"
radius-server host 10.0.0.20 key "radhost"
radius-server key "radglobal"
tacacs-server host 10.0.0.21 key "tachost"
sntp authentication key-id 1 authentication-mode md5 key-value "sntpplain"
aaa port-access supplicant 1 identity "supp" secret "suppplain"
key-chain "ospf-auth"
   key 1
      key-string "kcplain"
      exit
   exit
`;
        const results = run(rule, config, ArubaAOSSwitchSchema);
        expect(failures(rule, config, ArubaAOSSwitchSchema)).toEqual([
            { line: 3, level: 'error', nodeId: 'password operator user-name operator plaintext ****' },
            { line: 4, level: 'error', nodeId: 'radius-server host 10.0.0.20 key ****' },
            { line: 5, level: 'error', nodeId: 'radius-server key ****' },
            { line: 6, level: 'error', nodeId: 'tacacs-server host 10.0.0.21 key ****' },
            { line: 7, level: 'error', nodeId: 'sntp authentication key-id 1 authentication-mode md5 key-value ****' },
            { line: 8, level: 'error', nodeId: 'aaa port-access supplicant 1 identity supp secret ****' },
            { line: 11, level: 'error', nodeId: 'key-string ****' },
        ]);
        expect(results[0]?.message).toContain('no "encrypt-credentials"');
        expectNoLeak(results, ['opplain', 'radhost', 'radglobal', 'tachost', 'sntpplain', 'suppplain', 'kcplain']);
    });

    test('encrypted forms pass', () => {
        const config = `include-credentials
encrypt-credentials
encrypted-password manager user-name "manager" U2FsdGVkX1MGRpwManager00000=
radius-server host 10.0.0.20 encrypted-key "U2FsdGVkX1RADhostkey000000="
radius-server encrypted-key "U2FsdGVkX1RADglobalkey0000="
sntp authentication key-id 1 authentication-mode md5 encrypted-key "U2FsdGVkX1SNTP="
aaa port-access supplicant 1 identity "supp" encrypted-secret "U2FsdGVkX1SUPP="
`;
        expect(failures(rule, config, ArubaAOSSwitchSchema)).toEqual([]);
    });
});

describe('CUM-SEC-001 (Cumulus Linux)', () => {
    test('disabling NVUE secret encryption is a warning', () => {
        const config = `nv set system hostname leaf1
nv set system security encryption db state disabled
`;
        expect(failures(CumulusSecretEncryption, config, CumulusLinuxSchema)).toEqual([
            { line: 1, level: 'warning', nodeId: 'nv set system security encryption db state disabled' },
        ]);
        expect(failures(CumulusSecretEncryption, 'nv set system security encryption db state enabled\n', CumulusLinuxSchema)).toEqual([]);
    });
});

describe('ARISTA-SEC-001 (Arista EOS)', () => {
    const rule = EosSecretStorage;

    test('type 0 and untyped keys are errors, type 7 is info, type 8a passes', () => {
        const config = `tacacs-server host 10.0.0.1 key 0 tacplain
radius-server key 7 070C285F4D06
ntp authentication-key 1 md5 8a abcdefABCDEF==
router bgp 65000
   neighbor 192.0.2.1 password bgpplain
   neighbor 192.0.2.2 password 7 abc123==
interface Ethernet1
   ip ospf message-digest-key 1 md5 0 ospfplain
username admin secret 0 adminpw
`;
        const results = run(rule, config, AristaEOSSchema);
        expect(failures(rule, config, AristaEOSSchema)).toEqual([
            { line: 0, level: 'error', nodeId: 'tacacs-server host 10.0.0.1 key 0 ****' },
            { line: 1, level: 'info', nodeId: 'radius-server key 7 ****' },
            { line: 4, level: 'error', nodeId: 'neighbor 192.0.2.1 password ****' },
            { line: 5, level: 'info', nodeId: 'neighbor 192.0.2.2 password 7 ****' },
            { line: 7, level: 'error', nodeId: 'ip ospf message-digest-key 1 md5 0 ****' },
        ]);
        expectNoLeak(results, ['tacplain', 'bgpplain', 'ospfplain', '070C285F4D06']);
    });
});

describe('secret storage rules: vendor coverage', () => {
    const SECRET_RULES = ['CISCO-SEC-001', 'CISCO-SEC-002', 'JUN-SEC-002', 'HUAWEI-SEC-001', 'NOKIA-SEC-003', 'AOSSW-SEC-004', 'CUM-SEC-001', 'ARISTA-SEC-001'];

    test('each vendor gets only its own secret storage rule', () => {
        const expected: Record<string, string[]> = {
            'cisco-ios': ['CISCO-SEC-001'],
            'cisco-nxos': ['CISCO-SEC-002'],
            'juniper-junos': ['JUN-SEC-002'],
            'huawei-vrp': ['HUAWEI-SEC-001'],
            'nokia-sros': ['NOKIA-SEC-003'],
            'aruba-aosswitch': ['AOSSW-SEC-004'],
            'cumulus-linux': ['CUM-SEC-001'],
            'arista-eos': ['ARISTA-SEC-001'],
            // Platforms that always encrypt or offer no stronger form: no rule
            'paloalto-panos': [],
            'fortinet-fortigate': [],
            'extreme-exos': [],
            'extreme-voss': [],
            'aruba-wlc': [],
            'aruba-aoscx': [],
            'mikrotik-routeros': [],
            vyos: [],
        };
        for (const [vendor, ids] of Object.entries(expected)) {
            const got = getRulesByVendor(vendor)
                .map((r) => r.id)
                .filter((id) => SECRET_RULES.includes(id));
            expect({ vendor, ids: got }).toEqual({ vendor, ids });
        }
    });

    test('no secret storage rule fires on configurations of platforms without a stronger form', () => {
        const samples: Array<[VendorSchema, string]> = [
            [VyOSSchema, "set system login radius server 10.0.0.1 key 'radplain'\nset protocols bgp neighbor 192.0.2.1 password 'bgpplain'\n"],
            [PaloAltoPANOSSchema, 'deviceconfig {\n  system {\n    hostname fw1;\n  }\n}\n'],
            [FortinetFortiGateSchema, 'config user radius\n    edit "R1"\n        set secret ENC abc==\n    next\nend\n'],
            [ExtremeEXOSSchema, 'configure radius mgmt-access primary shared-secret encrypted "abc"\n'],
            [ExtremeVOSSSchema, 'radius server host 10.0.0.30 key ****** used-by cli\n'],
            [ArubaAOSCXSchema, 'radius-server host 10.0.0.1 key ciphertext AQBapABC\n'],
            [MikroTikRouterOSSchema, '/radius\nadd address=10.0.0.1 secret=radplain service=login\n'],
        ];
        const secretRules = allRules.filter((r) => SECRET_RULES.includes(r.id));
        expect(secretRules).toHaveLength(SECRET_RULES.length);
        for (const [schema, config] of samples) {
            const vendorRules = secretRules.filter((r) => getRulesByVendor(schema.id).includes(r));
            expect(vendorRules).toEqual([]);
        }
    });
});

describe('secret masking fails closed', () => {
    const nodeIds = (rule: IRule, config: string, vendor?: VendorSchema) => failures(rule, config, vendor).map((f) => f.nodeId);

    test('a quoted value split by an escaped quote is masked to the end of the statement', () => {
        const brace = 'system {\n    radius-server {\n        10.1.1.2 { secret "ab\\" CANARY2"; }\n    }\n}\n';
        expect(nodeIds(JunosSecretStorage, brace, JuniperJunOSSchema)).toEqual(['system radius-server 10.1.1.2 secret ****']);
        expectNoLeak(run(JunosSecretStorage, brace, JuniperJunOSSchema), ['CANARY2']);
        const set = 'set system radius-server 10.1.1.2 secret "ab\\" CANARY2"\n';
        expect(nodeIds(JunosSecretStorage, set, JuniperJunOSSchema)).toEqual(['system radius-server 10.1.1.2 secret ****']);
        const sros = 'configure\n    system\n        security\n            radius\n                server 4 address 10.1.1.4 secret "CANARY\\" CANARY4"\n            exit\n        exit\n    exit\nexit\n';
        expect(nodeIds(NokiaSecretStorage, sros, NokiaSROSSchema)).toEqual(['system security radius server 4 address 10.1.1.4 secret ****']);
        expectNoLeak(run(NokiaSecretStorage, sros, NokiaSROSSchema), ['CANARY4']);
    });

    test('values in unexpected shapes are masked to the end of the line', () => {
        const nxos = `radius-server host 10.1.1.1 key 3 CANARY7x
tacacs-server key 0 CANARY5 with space
radius-server host 10.1.1.2 key 7 "CANARY6" authentication accounting
`;
        expect(nodeIds(NxosSecretStorage, nxos, CiscoNXOSSchema)).toEqual([
            'radius-server host 10.1.1.1 key ****',
            'tacacs-server key 0 ****',
            'radius-server host 10.1.1.2 key 7 ****',
        ]);
        expect(nodeIds(HuaweiSecretStorage, 'snmp-agent community read simple CANARY10\n', HuaweiVRPSchema)).toEqual(['snmp-agent community read ****']);
        expect(nodeIds(AosSwitchSecretStorage, 'password manager user-name "plaintext" plaintext CANARY10\n', ArubaAOSSwitchSchema)).toEqual([
            'password manager user-name plaintext plaintext ****',
        ]);
        expect(nodeIds(CiscoSecretStorage, 'router isis\n area-password CANARY8 more words authenticate snp validate\n')).toEqual([
            'area-password ****',
        ]);
        const nokia = 'configure\n    system\n        security\n            radius\n                server 5 address 10.1.1.5 secret "CANARY9" port 1812 create\n            exit\n        exit\n    exit\nexit\n';
        expect(nodeIds(NokiaSecretStorage, nokia, NokiaSROSSchema)).toEqual(['system security radius server 5 address 10.1.1.5 secret ****']);
    });

    test('AOS-Switch: a user or identity named like a keyword is skipped', () => {
        const config = 'aaa port-access supplicant 1 identity "secret" secret CANARY11\n';
        expect(failures(AosSwitchSecretStorage, config, ArubaAOSSwitchSchema)).toEqual([
            { line: 0, level: 'error', nodeId: 'aaa port-access supplicant 1 identity secret secret ****' },
        ]);
        expectNoLeak(run(AosSwitchSecretStorage, config, ArubaAOSSwitchSchema), ['CANARY11']);
    });

    test('a pass anchored on a secret line does not print the value', () => {
        const results = run(CiscoSecretStorage, 'username admin secret 9 $9$hashedvalue\nhostname r1\n');
        expect(results).toEqual([expect.objectContaining({ passed: true, nodeId: 'username admin secret 9 ****' })]);
    });
});

describe('secret keywords used as names or free text', () => {
    test('Junos objects named like a secret keyword are not secrets', () => {
        const config = `set system login user secret class super-user
set protocols bgp group "secret" type internal
set system syslog file secret any any
set firewall family inet filter F term secret from protocol tcp
set groups secret system host-name x
set policy-options prefix-list secret 10.0.0.0/8
set interfaces ge-0/0/0 description "secret uplink"
`;
        expect(failures(JunosSecretStorage, config, JuniperJunOSSchema)).toEqual([]);
        const brace = 'system {\n    login {\n        user secret {\n            class super-user;\n        }\n    }\n}\n';
        expect(failures(JunosSecretStorage, brace, JuniperJunOSSchema)).toEqual([]);
    });

    test('SR OS objects named like a secret keyword are not secrets', () => {
        const classic = 'configure\n    system\n        security\n            user "secret"\n                access console\n            exit\n        exit\n    exit\nexit\n';
        expect(failures(NokiaSecretStorage, classic, NokiaSROSSchema)).toEqual([]);
        const md = 'configure {\n    router "Base" {\n        bgp {\n            group "secret" {\n                type internal\n            }\n        }\n    }\n}\n';
        expect(failures(NokiaSecretStorage, md, NokiaSROSSchema)).toEqual([]);
    });

    test('an unquoted Junos value of several words is not judged (invalid syntax, and the shape of an object name)', () => {
        const config = 'system {\n    radius-server {\n        10.1.1.4 { secret CANARY7 CANARY8; }\n    }\n}\n';
        expect(failures(JunosSecretStorage, config, JuniperJunOSSchema)).toEqual([]);
        expectNoLeak(run(JunosSecretStorage, config, JuniperJunOSSchema), ['CANARY7', 'CANARY8']);
    });

    test('VRP free text is not a command', () => {
        const config = `interface GigabitEthernet0/0/1
 description uplink password simple test
bgp 100
 peer 10.1.1.1 description password simple x
 peer 10.1.1.1 password simple bgpplain
`;
        expect(failures(HuaweiSecretStorage, config, HuaweiVRPSchema)).toEqual([{ line: 4, level: 'error', nodeId: 'peer 10.1.1.1 password simple ****' }]);
    });

    test('VRP: a secret that is the word "description", "remark" or "alias" is still judged', () => {
        const config = `bgp 100
 peer 10.1.1.1 password simple alias
 peer 10.1.1.2 password simple description
 peer 10.1.1.3 password simple remark
 peer 10.1.1.4 description uplink password simple x
radius-server shared-key description
snmp-agent community read remark
`;
        expect(failures(HuaweiSecretStorage, config, HuaweiVRPSchema)).toEqual([
            { line: 1, level: 'error', nodeId: 'peer 10.1.1.1 password simple ****' },
            { line: 2, level: 'error', nodeId: 'peer 10.1.1.2 password simple ****' },
            { line: 3, level: 'error', nodeId: 'peer 10.1.1.3 password simple ****' },
            { line: 5, level: 'warning', nodeId: 'radius-server shared-key ****' },
            { line: 6, level: 'warning', nodeId: 'snmp-agent community read ****' },
        ]);
    });
});

describe('EOS TCP-AO', () => {
    test('EOS: a neighbor using a shared-secret profile is not a password; the profile secrets are judged', () => {
        const config = `router bgp 65000
   neighbor 10.0.0.2 remote-as 65001
   neighbor 10.0.0.2 password shared-secret profile P algorithm aes-128-cmac-96
management security
   session shared-secret profile P
      secret 1 7 070C285F4D06 infinite infinite
      secret 2 profplain 2022-10-05 14:34:01 2022-12-05 14:34:01
      secret 3 8a abcdEF== infinite infinite
`;
        expect(failures(EosSecretStorage, config, AristaEOSSchema)).toEqual([
            { line: 5, level: 'info', nodeId: 'secret 1 7 ****' },
            { line: 6, level: 'error', nodeId: 'secret ****' },
        ]);
    });

    test('EOS: a neighbor password that is the word "shared-secret" is still judged', () => {
        const config = `router bgp 65000
   neighbor 10.0.0.2 remote-as 65001
   neighbor 10.0.0.2 password shared-secret
   neighbor 10.0.0.3 password 0 shared-secret
`;
        expect(failures(EosSecretStorage, config, AristaEOSSchema)).toEqual([
            { line: 2, level: 'error', nodeId: 'neighbor 10.0.0.2 password ****' },
            { line: 3, level: 'error', nodeId: 'neighbor 10.0.0.3 password 0 ****' },
        ]);
    });
});

describe('SR OS MACsec', () => {
    test('SR OS: the MACsec pre-shared-key index is not a secret; its cak is', () => {
        const classic = `configure
    macsec
        connectivity-association "ca1" create
            static-cak
                pre-shared-key 1 encryption-type aes-128-cmac create
                    cak "0102030405060708" hash2
                exit
                pre-shared-key 2 encryption-type aes-128-cmac create
                    cak "plaincak"
                exit
            exit
        exit
    exit
exit
`;
        expect(failures(NokiaSecretStorage, classic, NokiaSROSSchema)).toEqual([
            { line: 8, level: 'error', nodeId: 'macsec connectivity-association ca1 create static-cak pre-shared-key ****' },
        ]);
        const md = `configure {
    macsec {
        connectivity-association "ca1" {
            static-cak {
                pre-shared-key 1 {
                    encryption-type aes-128-cmac
                    cak "0102 hash2"
                }
            }
        }
    }
}
`;
        expect(failures(NokiaSecretStorage, md, NokiaSROSSchema)).toEqual([]);
    });

    test('SR OS: an IPsec pre-shared-key value is still judged', () => {
        const config = `configure
    service
        ies 1 customer 1 create
            interface "i1" create
                sap 1/1/1 create
                    ipsec-gw "g1"
                        pre-shared-key "psk1"
                        pre-shared-key "abcd" hash2
                    exit
                exit
            exit
        exit
    exit
exit
`;
        expect(failures(NokiaSecretStorage, config, NokiaSROSSchema)).toEqual([
            { line: 6, level: 'error', nodeId: 'service ies 1 customer 1 create interface i1 create sap 1/1/1 create ipsec-gw g1 pre-shared-key ****' },
        ]);
    });
});

describe('secret storage false negatives', () => {
    test('SR OS MD-CLI: a clear-text value of several words ending in "hash" is clear text', () => {
        const config = 'configure {\n    system {\n        security {\n            aaa {\n                remote-servers {\n                    tacplus {\n                        server 1 {\n                            secret "my pass hash"\n                        }\n                    }\n                }\n            }\n        }\n    }\n}\n';
        expect(failures(NokiaSecretStorage, config, NokiaSROSSchema)).toEqual([
            { line: 7, level: 'error', nodeId: 'system security aaa remote-servers tacplus server 1 secret ****' },
        ]);
    });

    test('Junos inactive and deactivated statements are not judged', () => {
        const brace = 'system {\n    radius-server {\n        inactive: 10.1.1.3 {\n            secret "inactiveplain";\n        }\n    }\n}\n';
        expect(failures(JunosSecretStorage, brace, JuniperJunOSSchema)).toEqual([]);
        const set = 'set system radius-server 10.1.1.2 secret "inactiveplain"\ndeactivate system radius-server 10.1.1.2\n';
        expect(failures(JunosSecretStorage, set, JuniperJunOSSchema)).toEqual([]);
    });

    test('AOS-Switch: the one-line key-chain form is judged', () => {
        expect(failures(AosSwitchSecretStorage, 'key-chain "kc" key 1 key-string "kcplain"\n', ArubaAOSSwitchSchema)).toEqual([
            { line: 0, level: 'error', nodeId: 'key-chain kc key 1 key-string ****' },
        ]);
    });
});

describe('older rules mask secrets in their node ids', () => {
    const ids = (config: string, vendor: VendorSchema, ruleIds: string[]) =>
        new RuleEngine()
            .run(new SchemaAwareParser({ vendor }).parse(config), getRulesByVendor(vendor.id))
            .filter((r) => ruleIds.includes(r.ruleId))
            .map((r) => `${r.ruleId} ${r.nodeId}`);

    test('Cisco IOS', () => {
        const config = 'enable password enplain\nusername admin password 0 userplain\nline vty 0 4\n password 7 0822455D0A16\n';
        expect(ids(config, CiscoIOSSchema, ['NET-AAA-003', 'NET-SEC-001', 'NET-SEC-004']).sort()).toEqual([
            'NET-AAA-003 enable password ****',
            'NET-SEC-001 password 7 ****',
            'NET-SEC-004 username admin password 0 ****',
        ]);
    });

    test('Arista EOS, Huawei VRP and Nokia SR OS', () => {
        const eos = 'ntp authentication-key 1 md5 0 ntpplain\nusername admin secret 0 adminplain\nenable password 0 enplain\nsnmp-server community commplain ro\n';
        for (const id of ids(eos, AristaEOSSchema, ['ARISTA-MGMT-001', 'ARISTA-MGMT-002', 'ARISTA-MGMT-009', 'ARI-SYS-002'])) {
            expect(id).not.toMatch(/ntpplain|adminplain|enplain|commplain/);
        }
        const vrp = 'ntp-service authentication-keyid 1 authentication-mode md5 plain ntpplain\naaa\n local-user admin password simple userplain\nhwtacacs-server template HT\n hwtacacs-server shared-key simple tacplain\n';
        const vrpIds = ids(vrp, HuaweiVRPSchema, ['HUAWEI-AAA-001', 'HUAWEI-AAA-003', 'HUAWEI-SYS-002']);
        expect(vrpIds).toContain('HUAWEI-AAA-001 local-user admin password simple ****');
        expect(vrpIds).toContain('HUAWEI-AAA-003 hwtacacs-server shared-key simple ****');
        for (const id of vrpIds) expect(id).not.toMatch(/ntpplain|userplain|tacplain/);
        const sros = 'configure\n    system\n        snmp\n            community "commplain" r version both\n        exit\n    exit\nexit\n';
        expect(ids(sros, NokiaSROSSchema, ['NOKIA-MGMT-003'])).toEqual(['NOKIA-MGMT-003 community ****']);
    });
});

describe('fail-closed masking helpers', () => {
    test('secretValueEnd (detection only) ends a value before allowlisted trailing words, and keeps one word', () => {
        const trailers = [['port', NUMBER], ['hash2']] as const;
        expect(secretValueEnd(['secret', 'x', 'hash2', 'port', '49'], 1, trailers)).toBe(2);
        expect(secretValueEnd(['secret', 'ab\\', 'tail', 'port', '49'], 1, trailers)).toBe(3);
        expect(secretValueEnd(['secret', 'hash2'], 1, trailers)).toBe(2);
        expect(secretValueEnd(['secret', 'x', 'port', 'abc'], 1, trailers)).toBe(4);
    });

    /** The first statement of `text` parsed as `vendor` (IOS by default), wrappers skipped. */
    const statementOf = (text: string, vendor?: VendorSchema): ConfigNode => {
        const first = (vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(text)[0];
        const node = first?.type === 'virtual_root' ? first.children[0] : first;
        if (!node) throw new Error('no statement');
        return node;
    };
    /** `quotedOwnWords` of a statement's own words, one flag per parameter. */
    const quotedFlags = (node: ConfigNode): boolean[] => node.params.map((_, i) => quotedOwnWords(node, 0)(i));

    test('quotedOwnWords splits like the parameters (it reads the node\'s words)', () => {
        expect(quotedFlags(statementOf('secret "a b" c'))).toEqual([false, true, false]);
        expect(quotedFlags(statementOf('secret "" x'))).toEqual([false, false]);
        expect(quotedFlags(statementOf('key "ab\\" cd"'))).toEqual([false, true, false]);
    });

    test('quotedOwnWords reads the node\'s words', () => {
        // a quoted first word
        expect(quotedFlags(statementOf('"my key" secret x'))).toEqual([true, false, false]);
        // an empty quoted word before a value is not a parameter: the flags stay aligned
        const empty = statementOf('authentication-key "" "S3cret Example"');
        expect(empty.params).toEqual(['authentication-key', 'S3cret Example']);
        expect(quotedFlags(empty)).toEqual([false, true]);
        // a quote inside a word reads two ways (as a character, or opening a string): every word counts as quoted
        expect(quotedFlags(statementOf("secret l'admin x"))).toEqual([true, true, true]);
        expect(quotedFlags(statementOf('secret ab\ufeffcd x'))).toEqual([true, true, true]);
        // own words are counted from `own`
        expect(quotedOwnWords(empty, 3)(4)).toBe(true);
        expect(quotedOwnWords(empty, 3)(3)).toBe(false);
        // a statement rebuilt from set input: words of its own text
        const set = new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(
            'set system radius-server 192.0.2.1 secret "S3cret Example"\n'
        );
        const leaf = (function find(nodes: readonly ConfigNode[]): ConfigNode | undefined {
            for (const n of nodes) {
                if (n.params[0] === 'secret') return n;
                const hit = find(n.children);
                if (hit) return hit;
            }
            return undefined;
        })(set);
        expect(leaf?.params).toEqual(['secret', 'S3cret Example']);
        if (leaf) expect(quotedFlags(leaf)).toEqual([false, true]);
        // words that do not line up with the parameters: every word counts as quoted
        const handBuilt: ConfigNode = { ...empty, words: [] };
        expect(quotedFlags(handBuilt)).toEqual([true, true]);
    });

    test('a clear-text value with a quote inside a word, or a word some readers split, is still reported', () => {
        const junos = (secret: string): string => `system {\n    radius-server {\n        192.0.2.1 secret ${secret};\n    }\n}\n`;
        const failed = (rule: IRule, config: string, vendor: VendorSchema): boolean => run(rule, config, vendor).some((r) => !r.passed);
        for (const secret of ["it's x", "l'admin x", 'ab\ufeffcd x', "p'q r's", '0 x"y z', 'ab"c d"e x']) {
            expect(failed(JunosSecretStorage, junos(secret), JuniperJunOSSchema)).toBe(true);
        }
        expect(failed(JunosSecretStorage, "set system radius-server 192.0.2.1 secret l'admin x\n", JuniperJunOSSchema)).toBe(true);
        const bgp = 'configure {\n    router "Base" {\n        bgp {\n            authentication-key l\'admin x\n        }\n    }\n}\n';
        expect(failed(NokiaSecretStorage, bgp, NokiaSROSSchema)).toBe(true);
        const ies =
            'configure {\n    ipsec {\n        ike-transform 1 {\n        }\n    }\n    service {\n        ies 1 {\n' +
            "            pre-shared-key l'admin x\n        }\n    }\n}\n";
        expect(failed(NokiaSecretStorage, ies, NokiaSROSSchema)).toBe(true);
    });

    test('maskSecretText masks after the first secret keyword and keeps storage types', () => {
        expect(maskSecretText('username admin privilege 15 password 0 abc')).toBe('username admin privilege 15 password 0 ****');
        expect(maskSecretText('enable secret level 15 5 $1$abc')).toBe('enable secret level 15 5 ****');
        expect(maskSecretText('snmp-server community "my comm" RO')).toBe('snmp-server community ****');
        expect(maskSecretText('hostname r1')).toBe('hostname r1');
    });
});

describe('maskSecretLine', () => {
    test("maskSecretLine reads the document's index", () => {
        const ast = new SchemaAwareParser({ vendor: JuniperJunOSSchema }).parse(
            'snmp {\n    community Sx7Kp2Lm9Qz {\n        authorization read-only;\n    }\n}\n'
        );
        const community = ast[0]?.children[0];
        expect(community).toBeDefined();
        if (!community) return;
        const context: Context = { getAst: () => ast };
        expect(maskSecretLine(community, context)).toBe('community ****');
        expect(maskSecretLine(community, undefined)).toBe(maskSecretText(community.id));
        expect(maskSecretLine(community, undefined)).toBe('community Sx7Kp2Lm9Qz');
    });

    const everyNode = (nodes: ConfigNode[]): ConfigNode[] => nodes.flatMap((n) => [n, ...everyNode(n.children)]);

    const sameWithoutTheEngine: [string, IRule, string, VendorSchema | undefined][] = [
        ['cisco ios', CiscoSecretStorage, 'username admin password 0 Sx7Kp2Lm9Qz\n', undefined],
        ['cisco nxos', NxosSecretStorage, 'radius-server host 192.0.2.3 key rawkey\n', undefined],
        ['arista', EosSecretStorage, 'tacacs-server host 192.0.2.1 key 0 tacplain\n', AristaEOSSchema],
        ['huawei', HuaweiSecretStorage, 'snmp-agent community read simple Sx7Kp2Lm9Qz\n', HuaweiVRPSchema],
        [
            'nokia',
            NokiaSecretStorage,
            'configure\n    system\n        security\n            radius\n                server 4 address 192.0.2.4 secret "Sx7Kp2Lm9Qz"\n            exit\n        exit\n    exit\nexit\n',
            NokiaSROSSchema,
        ],
        ['cumulus', CumulusSnmpDefaultCommunity, 'nv set service snmp-server readonly-community public access any\n', CumulusLinuxSchema],
        [
            'vyos',
            VyosNoPlaintextPassword,
            'system {\n    login {\n        user vyos {\n            authentication {\n                plaintext-password Sx7Kp2Lm9Qz\n            }\n        }\n    }\n}\n',
            VyOSSchema,
        ],
        ['aruba', RadiusKeyConfigured, 'hostname "SW1"\nradius-server host 192.0.2.5\n', ArubaAOSSwitchSchema],
    ];

    test.each(sameWithoutTheEngine)('a check called without the engine still works (%s)', (_name, rule, config, vendor) => {
        const ast = (vendor ? new SchemaAwareParser({ vendor }) : new SchemaAwareParser()).parse(config);
        const engine = new RuleEngine()
            .run(ast, [rule])
            .filter((r) => r.ruleId === rule.id)
            .map((r) => ({ passed: r.passed, nodeId: r.nodeId, line: r.loc?.startLine }));
        expect(engine.length).toBeGreaterThan(0);
        const selector = rule.selector?.toLowerCase();
        const direct = everyNode(ast)
            .filter((n) => selector === undefined || n.id.toLowerCase().startsWith(selector))
            .flatMap((n) => {
                const out = rule.check(n, { getAst: () => ast });
                return Array.isArray(out) ? out : [out];
            })
            .map((r) => ({ passed: r.passed, nodeId: r.nodeId, line: r.loc?.startLine }));
        expect(direct).toEqual(engine);
    });
});

describe('composed paths are masked line by line', () => {
    const S1 = 'Sx7Kp2Lm9Qz';
    const S2 = 'Sx4Nb8Vc1Rt';
    /** A secret with a quote inside a word. */
    const QUOTED = "Sx3Qw'5Er7Ty";

    const allNodes = (nodes: ConfigNode[]): ConfigNode[] => nodes.flatMap((n) => [n, ...allNodes(n.children)]);

    const parse = (config: string, vendor: VendorSchema) => new SchemaAwareParser({ vendor }).parse(config);

    /** The rule's own failed results, called without the engine and so without its second masking layer. */
    const ruleFailures = (rule: IRule, config: string, vendor: VendorSchema): RuleResult[] => {
        const ast = parse(config, vendor);
        const context: Context = { getAst: () => ast };
        return allNodes(ast)
            .flatMap((n) => {
                const out = rule.check(n, context);
                return Array.isArray(out) ? out : [out];
            })
            .filter((r) => !r.passed);
    };

    /** Neither the rule's own failures nor the engine's results show any of `secrets`. */
    const expectMasked = (rule: IRule, config: string, vendor: VendorSchema, secrets: string[]) => {
        const own = ruleFailures(rule, config, vendor);
        expect(own.length).toBeGreaterThan(0);
        expectNoLeak(own, secrets);
        expectNoLeak(run(rule, config, vendor), secrets);
    };

    test('maskedPath masks each statement by its own reading', () => {
        const ast = parse(`snmp {\n    community ${S1} {\n        authentication-key ${S2};\n    }\n}\n`, JuniperJunOSSchema);
        const context: Context = { getAst: () => ast };
        const snmp = ast[0];
        const community = snmp?.children[0];
        const key = community?.children[0];
        expect(key).toBeDefined();
        if (!snmp || !community || !key) return;
        expect(maskedPath([snmp, community, key], context).join(' ')).toBe('snmp community **** authentication-key ****');
        expect(maskedOwnLine(key, 1, context)).toBe('authentication-key ****');
        // a statement its reading leaves as written shows its words, as the path did before
        const quoted = parse('system {\n    radius-server {\n        "192.0.2.1" {\n            secret x;\n        }\n    }\n}\n', JuniperJunOSSchema);
        const server = quoted[0]?.children[0]?.children[0];
        expect(server).toBeDefined();
        if (!server) return;
        expect(maskedPath([server], { getAst: () => quoted })).toEqual(['192.0.2.1']);
    });

    test('a community above the key in the composed path is masked (Junos, brace and set)', () => {
        for (const config of [
            `snmp {\n    community ${S1} {\n        authentication-key ${S2};\n    }\n}\n`,
            `set snmp community ${S1} authentication-key ${S2}\n`,
        ]) {
            const own = ruleFailures(JunosSecretStorage, config, JuniperJunOSSchema);
            expect(own.map((r) => r.nodeId)).toEqual(['snmp community **** authentication-key ****']);
            expect(own[0]?.message).toContain('"snmp community **** authentication-key ****"');
            expectMasked(JunosSecretStorage, config, JuniperJunOSSchema, [S1, S2]);
        }
    });

    test('a community above the key in the composed path is masked (SR OS, classic and MD-CLI)', () => {
        const classic = `configure\n    system\n        security\n            snmp\n                community ${S1} r version both\n                    authentication-key ${S2}\n            exit\n        exit\n    exit\nexit\n`;
        expect(ruleFailures(NokiaSecretStorage, classic, NokiaSROSSchema).map((r) => r.nodeId)).toEqual([
            'system security snmp community **** authentication-key ****',
        ]);
        expectMasked(NokiaSecretStorage, classic, NokiaSROSSchema, [S1, S2]);
        const mdcli = `configure {\n    system {\n        security {\n            snmp {\n                community ${S1} {\n                    secret ${S2}\n                }\n            }\n        }\n    }\n}\n`;
        expect(ruleFailures(NokiaSecretStorage, mdcli, NokiaSROSSchema).map((r) => r.nodeId)).toEqual([
            'system security snmp community **** secret ****',
        ]);
        expectMasked(NokiaSecretStorage, mdcli, NokiaSROSSchema, [S1, S2]);
    });

    test('a community with a quote inside a word above the key is masked', () => {
        for (const community of [QUOTED, `"o'neil${S1}"`, `"${QUOTED}"`]) {
            const secrets = [S1, S2, QUOTED, QUOTED.replace("'", '')];
            expectMasked(
                JunosSecretStorage,
                `snmp {\n    community ${community} {\n        authentication-key ${S2};\n    }\n}\n`,
                JuniperJunOSSchema,
                secrets
            );
            expectMasked(
                NokiaSecretStorage,
                `configure\n    system\n        security\n            snmp\n                community ${community} r version both\n                    authentication-key "${S2}"\n            exit\n        exit\n    exit\nexit\n`,
                NokiaSROSSchema,
                secrets
            );
        }
    });

    test('each statement above the key is shown as its own line masks it (an ike-key)', () => {
        const cases: [IRule, VendorSchema, string][] = [
            [JunosSecretStorage, JuniperJunOSSchema, `security {\n    ike {\n        ike-key Example-Key-1 {\n            pre-shared-key ascii-text ${S2};\n        }\n    }\n}\n`],
            [NokiaSecretStorage, NokiaSROSSchema, `configure\n    ipsec\n        ike-key Example-Key-1\n            pre-shared-key "${S2}"\n        exit\n    exit\nexit\n`],
        ];
        for (const [rule, vendor, config] of cases) {
            const ast = parse(config, vendor);
            const context: Context = { getAst: () => ast };
            const ike = allNodes(ast).find((n) => n.id.startsWith('ike-key'));
            expect(ike).toBeDefined();
            if (!ike) return;
            const own = ruleFailures(rule, config, vendor);
            expect(own).toHaveLength(1);
            expect(own[0]?.nodeId).toContain(` ${maskSecretLine(ike, context)} pre-shared-key `);
            expectMasked(rule, config, vendor, [S2]);
        }
    });

    test('a default community in the path stays shown', () => {
        const junos = ruleFailures(JunosSecretStorage, `snmp {\n    community public {\n        authentication-key ${S2};\n    }\n}\n`, JuniperJunOSSchema);
        expect(junos.map((r) => r.nodeId)).toEqual(['snmp community public authentication-key ****']);
        const nokia = ruleFailures(
            NokiaSecretStorage,
            `configure\n    system\n        security\n            snmp\n                community "public" r version both\n                    authentication-key "${S2}"\n            exit\n        exit\n    exit\nexit\n`,
            NokiaSROSSchema
        );
        expect(nokia.map((r) => r.nodeId)).toEqual(['system security snmp community "public" **** authentication-key ****']);
        expectNoLeak(nokia, [S2]);
    });

    test('a secret before the value on the offending line is masked (AOS-Switch)', () => {
        const own = ruleFailures(AosSwitchSecretStorage, `radius-server host 192.0.2.1 encrypted-key ${S1} key ${S2}\n`, ArubaAOSSwitchSchema);
        expect(own.map((r) => r.nodeId)).toEqual(['radius-server host 192.0.2.1 encrypted-key ****']);
        expectMasked(AosSwitchSecretStorage, `radius-server host 192.0.2.1 encrypted-key ${S1} key ${S2}\n`, ArubaAOSSwitchSchema, [S1, S2]);
        expectMasked(AosSwitchSecretStorage, `radius-server host 192.0.2.1 encrypted-key ${QUOTED} key ${S2}\n`, ArubaAOSSwitchSchema, [QUOTED, S2]);
    });

    test('a community beside the key is not part of its path (AOS-Switch)', () => {
        for (const community of [`"${S1}"`, `"${QUOTED}"`, '"public"']) {
            const config = `snmp-server community ${community} operator\nradius-server key ${S2}\n`;
            expect(ruleFailures(AosSwitchSecretStorage, config, ArubaAOSSwitchSchema).map((r) => r.nodeId)).toEqual(['radius-server key ****']);
            expectMasked(AosSwitchSecretStorage, config, ArubaAOSSwitchSchema, [S1, S2, QUOTED]);
        }
    });
});

describe('composed paths never mask less than the path read as one line', () => {
    const S1 = 'Sx7Kp2Lm9Qz';
    const S2 = 'Sx4Nb8Vc1Rt';
    const S3 = 'Sx2Hj6Gf3Dw';

    const allNodes = (nodes: ConfigNode[]): ConfigNode[] => nodes.flatMap((n) => [n, ...allNodes(n.children)]);

    /** The failed results of `rule` called directly, through `RuleEngine.run` and through `scan`. */
    const everyWay = (rule: IRule, config: string, vendor: VendorSchema): Record<string, RuleResult[]> => {
        const ast = new SchemaAwareParser({ vendor }).parse(config);
        const context: Context = { getAst: () => ast };
        const direct = allNodes(ast).flatMap((n) => {
            const out = rule.check(n, context);
            return Array.isArray(out) ? out : [out];
        });
        const engine = new RuleEngine().run(ast, [rule]);
        const scanned = scan(config, { vendor, rules: { forVendor: () => [rule] }, engine: new RuleEngine(), suppressions: false }).results;
        const failed = (rs: RuleResult[]) => rs.filter((r) => r.ruleId === rule.id && !r.passed);
        return { direct: failed(direct), engine: failed(engine), scan: failed(scanned) };
    };

    /** Each way gives one failure whose node id is `nodeId` and whose message and node id show none of `hidden`. */
    const expectEveryWay = (rule: IRule, config: string, vendor: VendorSchema, nodeId: string, hidden: string[]) => {
        for (const [way, found] of Object.entries(everyWay(rule, config, vendor))) {
            expect([way, found.map((r) => r.nodeId)]).toEqual([way, [nodeId]]);
            for (const r of found) for (const h of hidden) {
                expect([way, r.message.includes(h)]).toEqual([way, false]);
                expect([way, r.nodeId.includes(h)]).toEqual([way, false]);
            }
        }
    };

    test('a community outside an SNMP section keeps the rest of the path masked (SR OS snippet)', () => {
        const config = `        community "${S1}" r version both\n            authentication-key "${S2}"\n`;
        expectEveryWay(NokiaSecretStorage, config, NokiaSROSSchema, 'community ****', [S1, S2, 'authentication-key', 'version']);
    });

    test('a community outside an SNMP section keeps the offending line masked (SR OS snippet)', () => {
        const config = `        community "${S1}" r version both\n            radius\n                server 1 address 192.0.2.1 secret "${S2}"\n`;
        expectEveryWay(NokiaSecretStorage, config, NokiaSROSSchema, 'community ****', [S1, S2, 'radius', '192.0.2.1']);
    });

    test('a value below a community outside an SNMP section stays masked (SR OS)', () => {
        const config = `configure\n    system\n        community "${S1}" r version both\n            foo ${S3}\n                authentication-key "${S2}"\n            exit\n        exit\n    exit\nexit\n`;
        expectEveryWay(NokiaSecretStorage, config, NokiaSROSSchema, 'system community ****', [S1, S2, S3, 'foo']);
    });

    test('a quoted "configure" is left out of the path (SR OS)', () => {
        const config = `"configure" system security snmp community "${S1}" r version both\n    authentication-key "${S2}"\nexit\n`;
        const found = everyWay(NokiaSecretStorage, config, NokiaSROSSchema);
        expect((found.direct ?? []).map((r) => r.nodeId)).toEqual(['system security snmp community **** authentication-key ****']);
        for (const rs of Object.values(found)) for (const r of rs) {
            expect(r.nodeId).not.toContain('configure');
            expect(r.message).not.toContain(S1);
            expect(r.message).not.toContain(S2);
        }
    });

    test('maskedOwnLine leaves one word shown when the words do not match the parameters', () => {
        const ast = new SchemaAwareParser({ vendor: NokiaSROSSchema }).parse(
            `configure\n    system\n        security\n            radius\n                server 1 address 192.0.2.1 secret "${S1}"\n            exit\n        exit\n    exit\nexit\n`
        );
        const context: Context = { getAst: () => ast };
        const server = allNodes(ast).find((n) => n.id.startsWith('server'));
        expect(server).toBeDefined();
        if (!server) return;
        expect(maskedOwnLine(server, 5, context)).toBe('server 1 address 192.0.2.1 secret ****');
        // a node whose words were dropped cannot be matched: only its first word stays shown
        expect(maskedOwnLine({ ...server, words: [] }, 5, context)).toBe('server ****');
    });
});
