import { describe, expect, test } from 'bun:test';
import { detectVendor, detectVendorWithConfidence, getVendor } from '../src';
import { cumulusLinuxMarkers } from '../src/parser/vendors/cumulus-linux.markers';
import { createDetectionSelector, type DetectionObservation } from '../src/parser/vendors/detect';
import { compatibilityWeight } from '../src/parser/vendors/detectionMarker';
import { detectionSample } from '../src/parser/vendors/detectionSample';
import { juniperJunosMarkers } from '../src/parser/vendors/juniper-junos.markers';
import { nokiaSrosMarkers } from '../src/parser/vendors/nokia-sros.markers';
import { vyosMarkers } from '../src/parser/vendors/vyos-vyos.markers';
import { rankedDecisions } from './fixtures/vendor-detection-witnesses';

const owned = rankedDecisions.filter(({ vendor }) => vendor === 'nokia-sros' || vendor === 'vyos' || vendor === 'juniper-junos');
const rows = [...nokiaSrosMarkers, ...vyosMarkers, ...juniperJunosMarkers];
const registered = [...cumulusLinuxMarkers, ...rows];
const selector = createDetectionSelector(registered, getVendor);

function selection(text: string, detector = selector): DetectionObservation {
  const observations: DetectionObservation[] = [];
  detector.withConfidence(text, (event) => observations.push(event));
  const selected = observations.find((event) => event.selected);
  if (!selected) throw new Error('Expected an observed selection');
  return selected;
}

function expectPublicParity(text: string): void {
  expect(selector.withConfidence(text)).toEqual(detectVendorWithConfidence(text));
  expect(selector.compatible(text)).toBe(detectVendor(text));
}

describe('Stream B vendor markers', () => {
  test('supplies all 32 pinned vendor ranks and stable identities', () => {
    expect(rows).toHaveLength(32);
    expect([...rows].sort((left, right) => right.weight - left.weight).map(({ id, vendorId, weight }) => ({
      id, vendor: vendorId, weight,
    }))).toEqual(owned.flatMap(({ id, rank, vendor }) => (
      vendor === null ? [] : [{ id, vendor, weight: compatibilityWeight(rank) }]
    )));
  });

  for (const row of owned) {
    for (const [index, witness] of row.witnesses.entries()) {
      test(row.id + ' witness ' + (index + 1) + ' (' + witness.name + ')', () => {
        const marker = rows.find(({ id }) => id === row.id);
        if (!marker) throw new Error('Missing marker ' + row.id);
        const sample = detectionSample(witness.text);
        const input = { sample, lines: sample.split('\n'), footer: witness.text.slice(-4000) };
        const evidence: string[] = [];
        expect(marker.matches(input)).toBe(true);
        expect(marker.matches(input, (id, region, start, end) => {
          const source = region === 'source' ? witness.text : input[region];
          expect(start).toBeGreaterThanOrEqual(0);
          expect(end).toBeLessThanOrEqual(source.length);
          expect(source.slice(start, end).trim()).not.toBe('');
          evidence.push(id);
        })).toBe(true);
        expect(evidence).toEqual([...witness.markers]);
        expect(selection(witness.text).id).toBe(witness.firstDecision);
        expectPublicParity(witness.text);
      });
    }

    test('omitting ' + row.id + ' removes its winning decision', () => {
      const witness = row.witnesses.find(({ firstDecision }) => firstDecision === row.id);
      if (!witness) throw new Error('Missing first-place witness for ' + row.id);
      const omitted = createDetectionSelector(registered, getVendor, new Set([row.id]));
      expect(selection(witness.text, omitted).id).not.toBe(row.id);
      expect(selection(witness.text).id).toBe(row.id);
    });
  }

  test('keeps Nokia full context, VyOS footer, Nokia structure and Cumulus in precedence order', () => {
    const full = '/configure system name "example"\n';
    const footer = '// vyos-config-version: "example"\n';
    const mdCli = 'configure {\n}\n';
    const frr = 'frr version 9.1\n';
    const vyosSet = 'set interfaces ethernet eth0 address dhcp\n';
    const cases = [
      [full + footer + mdCli + frr, 'nokia-sros/full-context-or-timos'],
      [frr + mdCli + footer + full, 'nokia-sros/full-context-or-timos'],
      [footer + mdCli + frr, 'vyos/version-footer'],
      [frr + mdCli + footer, 'vyos/version-footer'],
      [mdCli + frr, 'nokia-sros/md-cli-structure'],
      [frr + mdCli, 'nokia-sros/md-cli-structure'],
      [frr + vyosSet, 'cumulus-linux/frr-config'],
      [vyosSet + frr, 'cumulus-linux/frr-config'],
    ] as const;
    for (const [text, expected] of cases) {
      expect(selection(text).id).toBe(expected);
      expectPublicParity(text);
    }
  });

  test('retains the classic SAP decision after suppressing the earlier MD-CLI evidence', () => {
    const text = ' sap 1/1/1:10\n';
    const omitted = createDetectionSelector(registered, getVendor, new Set(['nokia-sros/md-cli-structure']));
    expect(selection(text).id).toBe('nokia-sros/md-cli-structure');
    expect(selection(text, omitted).id).toBe('nokia-sros/sap-port');
    expect(omitted.withConfidence(text).vendor).toBe(selector.withConfidence(text).vendor);
  });

  test('reports the MD-CLI votes needed to exceed one competing Junos vote', () => {
    const text = 'configure {\n description example;\n admin-state enable\n}\n';
    const adminState = text.indexOf('admin-state');
    expect(selection(text).spans).toEqual([
      { id: 'configure-brace', start: 0, end: 'configure {'.length },
      { id: 'admin-state', start: adminState, end: adminState + 'admin-state enable'.length },
    ]);
    expectPublicParity(text);
  });

  test('uses precise raw offsets for a footer beyond the leading sample', () => {
    const prefix = 'system {\n host-name example;\n}\n# ' + 'x'.repeat(4500);
    const footer = '// vyos-config-version:';
    const text = prefix + '\r\n' + footer + ' "example"\r\n';
    expect(selection(text).spans).toEqual([{
      id: 'vyos-footer', start: prefix.length + 2, end: prefix.length + 2 + footer.length,
    }]);
    expectPublicParity(text);
  });

  test('emits neither partial MD-CLI scores nor partial VyOS brace evidence', () => {
    const cases = [
      ['nokia-sros/md-cli-structure', 'configure {\n description example;\n}\n'],
      ['vyos/brace-leaf-without-semicolon', 'system {\n host-name example;\n}\n'],
      ['vyos/brace-export-comment', '/* comment only */\n'],
      ['vyos/nat-rule', 'nat {\n source {\n }\n}\nrule 10\n'],
      ['nokia-sros/port-admin-state', 'port 1/1/1\nexit\n admin-state enable # example\n'],
    ] as const;
    for (const [id, sample] of cases) {
      const marker = rows.find((row) => row.id === id);
      if (!marker) throw new Error('Missing negative control ' + id);
      const evidence: string[] = [];
      expect(marker.matches({ sample, lines: sample.split('\n'), footer: sample }, (name) => evidence.push(name))).toBe(false);
      expect(evidence).toEqual([]);
    }
  });
});
