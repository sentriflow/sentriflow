// packages/vscode/test/vendor-detection.test.ts
//
// Unit tests for vendor detection decisions and notices.

import { describe, expect, test } from 'bun:test';
import { IncrementalParser, JuniperJunOSSchema } from '@sentriflow/core';
import {
  MAX_WARNING_LINES,
  PARSER_NOTICE_SOURCE,
  VENDOR_LOW_CONFIDENCE_CODE,
  VENDOR_NOTICE_SOURCE,
  VENDOR_UNDETECTED_CODE,
  clearVendorUndetected,
  getVendorUndetectedReason,
  markVendorUndetected,
  parseWarningNotices,
  resolveVendorForScan,
  vendorNotice,
} from '../src/services/vendorDetection';

const GIBBERISH = 'lorem ipsum dolor sit amet\nconsectetur adipiscing elit\n';
const CISCO = 'Building configuration...\nhostname r1\n!\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n';
const JUNOS = 'system {\n    host-name r1;\n}\n';

describe('resolveVendorForScan', () => {
  test('undetectable text is reported, not scanned as Cisco IOS', () => {
    const r = resolveVendorForScan({ setting: 'auto', text: GIBBERISH });
    expect(r.kind).toBe('undetected');
    if (r.kind === 'undetected') expect(r.reason.length).toBeGreaterThan(0);
  });

  test('unsupported platform (Cisco ASA) is reported with its name', () => {
    const r = resolveVendorForScan({ setting: 'auto', text: ': ASA Version 9.8(1)\nhostname fw\n' });
    expect(r.kind).toBe('unsupported');
    if (r.kind === 'unsupported') expect(r.reason).toContain('ASA');
  });

  test('vendor-specific syntax is detected with high confidence', () => {
    const r = resolveVendorForScan({ setting: 'auto', text: JUNOS });
    expect(r.kind).toBe('vendor');
    if (r.kind === 'vendor') {
      expect(r.confidence).toBe('high');
      expect(vendorNotice(r)).toBeNull();
    }
  });

  test('Cisco IOS markers are high confidence', () => {
    const r = resolveVendorForScan({ setting: 'auto', text: CISCO });
    expect(r.kind).toBe('vendor');
    if (r.kind === 'vendor') expect(r.confidence).toBe('high');
  });

  test('a per-document override wins over undetectable text and the setting', () => {
    const r = resolveVendorForScan({ override: 'juniper-junos', setting: 'cisco-ios', text: GIBBERISH });
    expect(r.kind).toBe('vendor');
    if (r.kind === 'vendor') {
      expect(r.confidence).toBe('explicit');
      expect(typeof r.option).toBe('object');
      if (typeof r.option === 'object') expect(r.option.id).toBe('juniper-junos');
    }
  });

  test('a global vendor setting skips detection', () => {
    const r = resolveVendorForScan({ setting: 'juniper-junos', text: GIBBERISH });
    expect(r.kind).toBe('vendor');
    if (r.kind === 'vendor') expect(r.confidence).toBe('explicit');
  });

  test('a stale override does not suppress an explicit workspace vendor', () => {
    const result = resolveVendorForScan({ override: 'old-vendor', setting: 'cisco-ios', text: GIBBERISH });
    expect(result).toMatchObject({ kind: 'vendor', confidence: 'explicit', option: { id: 'cisco-ios' } });
  });

  test('an invalid override falls back to detection', () => {
    const r = resolveVendorForScan({ override: 'nope', setting: 'auto', text: GIBBERISH });
    expect(r.kind).toBe('undetected');
  });
});

describe('vendorNotice', () => {
  test('undetected vendor gives an info notice at line 1 with the reason', () => {
    const n = vendorNotice({ kind: 'undetected', reason: 'no known syntax' });
    expect(n).toEqual({
      line: 0,
      message: "SentriFlow couldn't detect the vendor (no known syntax) — choose one",
      source: VENDOR_NOTICE_SOURCE,
      code: VENDOR_UNDETECTED_CODE,
    });
  });

  test('low confidence gives a hint', () => {
    const n = vendorNotice({ kind: 'vendor', option: 'auto', confidence: 'low', reason: 'generic' });
    expect(n?.code).toBe(VENDOR_LOW_CONFIDENCE_CODE);
    expect(n?.line).toBe(0);
  });

  test('explicit and high confidence give no notice', () => {
    expect(vendorNotice({ kind: 'vendor', option: 'auto', confidence: 'high', reason: '' })).toBeNull();
    expect(vendorNotice({ kind: 'vendor', option: 'auto', confidence: 'explicit', reason: '' })).toBeNull();
  });
});

describe('parseWarningNotices', () => {
  const warning = (lines: number[]) => ({
    code: 'UNBALANCED_BRACES' as const,
    message: 'Unbalanced braces',
    lines,
  });

  test('one notice per affected line, sorted and de-duplicated', () => {
    const notices = parseWarningNotices([warning([5, 2, 5])], 10);
    expect(notices.map((n) => n.line)).toEqual([2, 5]);
    expect(notices[0]?.source).toBe(PARSER_NOTICE_SOURCE);
    expect(notices[0]?.code).toBe('UNBALANCED_BRACES');
  });

  test('warning without usable lines is shown at line 1', () => {
    expect(parseWarningNotices([warning([])], 3).map((n) => n.line)).toEqual([0]);
    expect(parseWarningNotices([warning([99])], 3).map((n) => n.line)).toEqual([0]);
  });

  test('many lines are capped and the rest counted', () => {
    const lines = Array.from({ length: MAX_WARNING_LINES + 5 }, (_, i) => i);
    const notices = parseWarningNotices([warning(lines)], 1000);
    expect(notices.length).toBe(MAX_WARNING_LINES);
    expect(notices[notices.length - 1]?.message).toContain('+5 more lines');
  });

  test('real parser warnings from IncrementalParser surface as notices', () => {
    const parser = new IncrementalParser({ vendor: JuniperJunOSSchema });
    const text = 'system {\n    host-name r1;\n    services {\n';
    parser.parse('doc', text, 1);
    const notices = parseWarningNotices(parser.getWarnings('doc'), text.split('\n').length);
    expect(notices.length).toBeGreaterThan(0);
    expect(notices.every((n) => n.source === PARSER_NOTICE_SOURCE)).toBe(true);
  });
});

describe('undetected document tracking', () => {
  test('mark, read and clear', () => {
    expect(getVendorUndetectedReason('file:///a')).toBeUndefined();
    markVendorUndetected('file:///a', 'why');
    expect(getVendorUndetectedReason('file:///a')).toBe('why');
    clearVendorUndetected('file:///a');
    expect(getVendorUndetectedReason('file:///a')).toBeUndefined();
  });
});
