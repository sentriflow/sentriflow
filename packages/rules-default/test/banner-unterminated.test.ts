// An unterminated banner whose first line holds only its delimiter
// (`banner login ^C` with no closing `^C`) keeps the text lines after it, up
// to the next blank line, comment line or block, so the banner rules see its
// text and the rules after it still run.

import { describe, expect, test } from 'bun:test';
import { CiscoIOSSchema } from '@sentriflow/core';
import { CiscoLoginBannerNoDisclosure, VtyNoTelnet } from '../src/cisco/ios-rules';
import { failures } from './helpers/rule-test';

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
