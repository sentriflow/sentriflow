import { describe, expect, test } from 'bun:test';
import { detectVendorWithConfidence, explainVendorDetection, getVendor } from '../src';
import { outerDecisions, rankedDecisions } from './fixtures/vendor-detection-witnesses';

describe('opt-in vendor detection evidence', () => {
  test('adjacent Cumulus and RouterOS ranks lower only advisory confidence', () => {
    const text = 'frr version 9.1\n/interface ethernet\n';
    const explanation = explainVendorDetection(text);
    expect(explanation.selection).toEqual(detectVendorWithConfidence(text));
    expect(explanation.selection.vendor).toBe(getVendor('cumulus-linux'));
    expect(explanation.selection.confidence).toBe('high');
    expect(explanation.confidence).toBe('low');
    expect(explanation.margin).toBe(1);
    expect(explanation.matches).toEqual([
      expect.objectContaining({ markerId: 'cumulus-linux/frr-config', vendorId: 'cumulus-linux', rank: 15, weight: 152, lines: [0] }),
      expect.objectContaining({ markerId: 'mikrotik-routeros/interface-path', vendorId: 'mikrotik-routeros', rank: 16, weight: 151, lines: [1] }),
    ]);
    expect(explanation.runnerUp).toEqual(explanation.matches[1] ?? null);
  });

  test('PAN-OS keeps priority over VyOS in both source orders and maps actual rows', () => {
    const panos = 'set service gui protocol tcp port 8443';
    const vyos = 'set interfaces ethernet eth0 address dhcp';
    for (const [text, mainLine, runnerLine] of [
      [panos + '\r\n' + vyos, 0, 1],
      [vyos + '\r\n' + panos, 1, 0],
    ] as const) {
      const explanation = explainVendorDetection(text);
      expect(explanation.selection).toEqual(detectVendorWithConfidence(text));
      expect(explanation.confidence).toBe('high');
      expect(explanation.margin).toBe(6);
      expect(explanation.matches[0]).toMatchObject({
        markerId: 'paloalto-panos/set-service-object', vendorId: 'paloalto-panos', rank: 41, lines: [mainLine],
      });
      expect(explanation.runnerUp).toMatchObject({
        markerId: 'vyos/set-specific', vendorId: 'vyos', rank: 47, lines: [runnerLine],
      });
    }
  });

  test('preserves the same-vendor matches without treating them as the runner', () => {
    const evidence = explainVendorDetection('auto swp1\nfrr version 9.1\n/interface ethernet\n');
    expect(evidence.matches.map(({ markerId }) => markerId)).toEqual([
      'cumulus-linux/swp-interface', 'cumulus-linux/frr-config', 'mikrotik-routeros/interface-path',
    ]);
    expect(evidence.runnerUp?.vendorId).toBe('mikrotik-routeros');
    expect(evidence.margin).toBe(8);
  });

  test('compares a late fixed band but stops at a shared set gate', () => {
    const late = explainVendorDetection('feature bgp\ndaemon TerminAttr\n');
    expect(late.matches[0]).toMatchObject({ markerId: 'cisco-nxos/feature', lines: [0] });
    expect(late.runnerUp).toMatchObject({ markerId: 'arista-eos/daemon', lines: [1] });
    expect(late.margin).toBe(8);

    const shared = explainVendorDetection('set system host-name example\nfeature bgp\n');
    expect(shared.selection.vendor).toBe(getVendor('juniper-junos'));
    expect(shared.selection.confidence).toBe('low');
    expect(shared.matches.map(({ markerId }) => markerId)).toEqual(['shared-junos-vyos-set']);
    expect(shared.runnerUp).toBeNull();
    expect(shared.margin).toBeNull();
  });

  test('projects CRLF witnesses across a skipped preamble to original zero-based lines', () => {
    const text = '# TiMOS-B-23.10.R1\r\n' + '# inventory with no marker\r\n'.repeat(200) + 'frr version 9.1\r\n';
    const evidence = explainVendorDetection(text);
    expect(evidence.selection).toEqual(detectVendorWithConfidence(text));
    expect(evidence.matches[0]).toMatchObject({ markerId: 'nokia-sros/full-context-or-timos', lines: [0] });
    expect(evidence.runnerUp).toMatchObject({ markerId: 'cumulus-linux/frr-config', lines: [201] });
  });

  test('counts a bare CR between two recognised marker lines', () => {
    const text = 'frr version 9.1\r/interface ethernet\r';
    const evidence = explainVendorDetection(text);
    expect(evidence.selection).toEqual(detectVendorWithConfidence(text));
    expect(evidence.matches[0]?.lines).toEqual([0]);
    expect(evidence.runnerUp?.lines).toEqual([1]);
  });

  test('keeps early evidence exact before a long irrelevant suffix', () => {
    const suffix = '.'.repeat(512 * 1024);
    for (const ending of ['\n', '\r\n', '\r']) {
      const prefix = 'frr version 9.1' + ending + '/interface ethernet' + ending;
      const expected = explainVendorDetection(prefix);
      const withSuffix = explainVendorDetection(prefix + suffix);
      expect(withSuffix).toEqual(expected);
      expect(withSuffix.matches[0]?.lines).toEqual([0]);
      expect(withSuffix.runnerUp?.lines).toEqual([1]);
    }
  });

  test('maps the bounded VyOS footer and compound FortiOS witness lines', () => {
    const footer = 'system {\r\n host-name example;\r\n}\r\n' + '# inventory\r\n'.repeat(500) + '// vyos-config-version: "example"\r\n';
    expect(explainVendorDetection(footer).matches[0]).toMatchObject({ markerId: 'vyos/version-footer', lines: [503] });

    const fortios = ['# intro', 'config switch-controller managed-switch', ' edit "example"', ' next', 'end', ''];
    expect(explainVendorDetection(fortios.join('\n')).matches[0]).toMatchObject({
      markerId: 'fortinet-fortigate/config-edit-next', lines: [1, 2, 3],
    });
    const crlf = fortios.join('\r\n');
    expect(explainVendorDetection(crlf).selection).toEqual(detectVendorWithConfidence(crlf));
  });

  test('authoritative gates and IOS fallback have neither comparable runner nor numeric margin', () => {
    for (const [text, id, lines] of [
      ['<?xml version="1.0"?>\n<sample>\n/interface ethernet\n</sample>', 'xml-terminal', [0]],
      ['ASA Version 9.16\nhostname example\n', 'unsupported-cisco-asa', [0]],
      ['hostname private-caller-sentinel\r\n', 'weak-ios', [0]],
      ['version 15.2\n', 'strong-ios', [0]],
      ['', 'no-marker', []],
    ] as const) {
      const evidence = explainVendorDetection(text);
      expect(evidence.selection).toEqual(detectVendorWithConfidence(text));
      expect(evidence.confidence).toBe(evidence.selection.confidence);
      expect(evidence.runnerUp).toBeNull();
      expect(evidence.margin).toBeNull();
      expect(evidence.matches).toEqual([expect.objectContaining({ markerId: id, lines: [...lines] })]);
      expect(JSON.stringify(evidence)).not.toContain('private-caller-sentinel');
    }
    const unsupported = explainVendorDetection('ASA Version 9.16\n');
    expect(unsupported.matches[0]).toMatchObject({ vendorId: null, unsupportedLabel: 'Cisco ASA' });
  });

  test('a decisive long set tail has bounded evidence and an unsuccessful one leaves only the fallback', () => {
    const prefix = 'set load-balancing wan rule 1 description example\n'.repeat(100);
    const chosen = explainVendorDetection(prefix + 'set interfaces ethernet eth0 address dhcp\n');
    expect(chosen.selection.vendor).toBe(getVendor('vyos'));
    expect(chosen.matches).toEqual([
      expect.objectContaining({ markerId: 'unshared-set-tail', rank: null, weight: null, lines: [0, 100] }),
    ]);
    expect(chosen.runnerUp).toBeNull();
    expect(chosen.margin).toBeNull();
    expect(explainVendorDetection(prefix).matches).toEqual([
      expect.objectContaining({ markerId: 'no-marker', lines: [] }),
    ]);
  });

  test('keeps the exact selection and canonical schema for every audited witness', () => {
    for (const row of [...rankedDecisions, ...outerDecisions]) {
      for (const { text } of row.witnesses) {
        const explanation = explainVendorDetection(text);
        const ordinary = detectVendorWithConfidence(text);
        expect(explanation.selection).toEqual(ordinary);
        expect(explanation.selection.vendor).toBe(ordinary.vendor);
      }
    }
  });
});
