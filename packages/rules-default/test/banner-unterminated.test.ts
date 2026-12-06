// An unterminated banner whose first line holds only its delimiter
// (`banner login ^C` with no closing `^C`) carries the text lines after it,
// up to the next blank line, comment line, block or lowercase statement, so
// the banner rules see its text. Those lines are still parsed as
// configuration: every rule reports what it reported before, and the banner
// rules add their own result.

import { describe, expect, test } from 'bun:test';
import { CiscoIOSSchema, RuleEngine, SchemaAwareParser, getVendor } from '@sentriflow/core';
import { getRulesByVendor } from '../src/index';
import { CiscoLoginBannerNoDisclosure, VtyNoTelnet } from '../src/cisco/ios-rules';
import { failures } from './helpers/rule-test';

/** `ruleId@startLine` of every failing result of the vendor's rules, sorted. */
const findings = (vendor: string, config: string): string[] =>
    new RuleEngine()
        .run(new SchemaAwareParser({ vendor: getVendor(vendor) }).parse(config), getRulesByVendor(vendor))
        .filter((r) => !r.passed)
        .map((r) => `${r.ruleId}@${r.loc?.startLine}`)
        .sort();

describe('unterminated banners', () => {
    test('CISCO-MGMT-008 reads the text of an unterminated login banner', () => {
        const results = failures(
            CiscoLoginBannerNoDisclosure,
            'banner login ^C\nIOS-XE router\n!\nline vty 0 4\n login\n',
            CiscoIOSSchema
        );
        expect(results.map((r) => [r.level, r.loc?.startLine])).toEqual([['warning', 0]]);
    });

    test('CISCO-MGMT-008 passes an unterminated login banner without system information', () => {
        expect(
            failures(CiscoLoginBannerNoDisclosure, 'banner login ^C\nAuthorized access only\n!\n', CiscoIOSSchema)
        ).toEqual([]);
    });

    test('NET-MGMT-001 still runs on the VTY block right after the banner text', () => {
        const results = failures(
            VtyNoTelnet,
            'banner login ^C\nAuthorized access only\nline vty 0 4\n transport input telnet\n',
            CiscoIOSSchema
        );
        expect(results).toHaveLength(1);
        expect(results[0]?.level).toBe('error');
        expect(results[0]?.message.startsWith('VTY allows Telnet')).toBe(true);
        expect(results[0]?.loc?.startLine).toBe(3);
    });
});

// Expected lists: the findings before banner text was read, plus the banner
// rules' own result (none where the text holds no system information)
describe('banner text never hides configuration', () => {
    test('IOS: the statements between the banner text and the next block are checked', () => {
        const config =
            'banner login ^C\nAuthorized only\nno service password-encryption\nip http server\n' +
            'snmp-server community public RW\nenable password S3cret-Example\n' +
            'username admin password 0 S3cret-Example\nline vty 0 4\n transport input telnet\n';
        expect(findings('cisco-ios', config)).toEqual([
            'JSON-CISCO-005@7',
            'NET-AAA-003@5',
            'NET-MGMT-001@8',
            'NET-MGMT-005@3',
            'NET-SEC-004@6',
            'NET-SNMP-002@4',
            'NET-SNMP-004@4',
        ]);
    });

    test('IOS: the statements after a banner near the end of the text are checked', () => {
        const config =
            'hostname R1\nbanner motd ^C\nAuthorized only\nip http server\n' +
            'snmp-server community public RW\nenable password S3cret-Example\n';
        expect(findings('cisco-ios', config)).toEqual([
            'NET-AAA-003@5',
            'NET-MGMT-005@3',
            'NET-SNMP-002@4',
            'NET-SNMP-004@4',
        ]);
    });

    test('ArubaOS: telnet cli after the banner text is checked', () => {
        expect(findings('aruba-wlc', 'banner motd #\nPrivate\ntelnet cli\nsnmp-server community public\n')).toEqual([
            'ARU-SEC-002@3',
            'ARU-SEC-003@2',
        ]);
    });

    test('IOS: a banner indented under line vty does not hide the lines of its block', () => {
        const config = 'line vty 0 4\n banner login ^C\n transport input telnet\n login\nip http server\n!\n';
        expect(findings('cisco-ios', config)).toEqual(['JSON-CISCO-005@0', 'NET-MGMT-001@2', 'NET-MGMT-005@4']);
    });

    test('CISCO-MGMT-008 does not read a statement after the banner text as banner text', () => {
        const config = 'banner login ^C\nAuthorized only\nusername cisco secret S3cret-Example\n';
        expect(failures(CiscoLoginBannerNoDisclosure, config, CiscoIOSSchema)).toEqual([]);
        expect(findings('cisco-ios', config)).toEqual([]);
    });

    test('IOS: the register case adds only the banner finding', () => {
        expect(findings('cisco-ios', 'banner login ^C\nIOS-XE router\n!\nline vty 0 4\n login\n')).toEqual([
            'CISCO-MGMT-008@0',
            'JSON-CISCO-005@3',
            'NET-MGMT-001@3',
        ]);
    });

    test('NX-OS: the statements after the banner text are checked and the banner rule reads the text', () => {
        const config =
            'banner motd #\nNX-OS switch\nfeature telnet\nsnmp-server community public group network-admin\n';
        expect(findings('cisco-nxos', config)).toEqual([
            'CISCO-MGMT-009@2',
            'NET-SNMP-002@3',
            'NXOS-MGMT-008@0',
            'NXOS-SNMP-003@3',
        ]);
    });
    test('limit: wrapped banner text that goes on in lowercase is read only up to that line', () => {
        const config =
            'banner login ^C\nThis system is the property of Example Corp. Access to this\n' +
            'system running Cisco IOS Version 15.2 is restricted.\n!\n';
        expect(failures(CiscoLoginBannerNoDisclosure, config, CiscoIOSSchema)).toEqual([]);
        expect(findings('cisco-ios', config)).toEqual([]);
    });

    test('limit: a capitalised statement after the banner text is read as banner text and still checked', () => {
        const config = 'banner login ^C\nAuthorized only\nUsername cisco password 0 S3cret-Example\n!\n';
        expect(findings('cisco-ios', config)).toEqual(['CISCO-MGMT-008@0', 'NET-SEC-004@2']);
    });
});
