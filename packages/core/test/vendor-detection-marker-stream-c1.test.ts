import { describe, expect, test } from 'bun:test';
import { detectVendor, detectVendorWithConfidence, getVendor, NXOS_STATEMENT_MARKERS as legacyNxosStatements } from '../src';
import { aristaEosMarkers } from '../src/parser/vendors/arista-eos.markers';
import { arubaAosCxMarkers } from '../src/parser/vendors/aruba-aoscx.markers';
import { arubaAosSwitchMarkers } from '../src/parser/vendors/aruba-aosswitch.markers';
import { arubaWlcMarkers } from '../src/parser/vendors/aruba-wlc.markers';
import { ciscoNxosMarkers, NXOS_STATEMENT_MARKERS } from '../src/parser/vendors/cisco-nxos.markers';
import { createDetectionSelector, type DetectionObservation } from '../src/parser/vendors/detect';
import { compatibilityWeight } from '../src/parser/vendors/detectionMarker';
import { detectionSample } from '../src/parser/vendors/detectionSample';
import { rankedDecisions } from './fixtures/vendor-detection-witnesses';

const owned = rankedDecisions.filter(({ rank }) => rank >= 62 && rank <= 101);
const rows = [...arubaWlcMarkers, ...arubaAosCxMarkers, ...arubaAosSwitchMarkers, ...ciscoNxosMarkers, ...aristaEosMarkers];
const selector = createDetectionSelector(rows, getVendor);

function selectedDecision(text: string, candidate = selector): DetectionObservation {
  const observations: DetectionObservation[] = [];
  candidate.withConfidence(text, (event) => observations.push(event));
  const selected = observations.find((event) => event.selected);
  if (!selected) throw new Error('Expected a selected decision');
  return selected;
}

function expectPublicParity(text: string): void {
  expect(selector.withConfidence(text)).toEqual(detectVendorWithConfidence(text));
  expect(selector.compatible(text)).toBe(detectVendor(text));
}

describe('Stream C1 vendor markers', () => {
  test('supplies the 40 pinned vendor ranks and stable identities', () => {
    expect(rows).toHaveLength(40);
    expect(rows.map(({ id, vendorId, weight }) => ({ id, vendor: vendorId, weight }))).toEqual(owned.flatMap(({ id, rank, vendor }) => (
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
        expect(selectedDecision(witness.text).id).toBe(witness.firstDecision);
        expectPublicParity(witness.text);
      });
    }

    test('omitting ' + row.id + ' removes its winning decision', () => {
      const witness = row.witnesses.find(({ firstDecision }) => firstDecision === row.id);
      if (!witness) throw new Error('Missing first-place witness for ' + row.id);
      const omitted = createDetectionSelector(rows, getVendor, new Set([row.id]));
      expect(selectedDecision(witness.text).id).toBe(row.id);
      expect(selectedDecision(witness.text, omitted).id).not.toBe(row.id);
    });
  }

  test('exports all six NX-OS statement expressions in their legacy order', () => {
    const patterns = (values: readonly RegExp[]) => values.map(({ source, flags }) => ({ source, flags }));
    expect(NXOS_STATEMENT_MARKERS).toHaveLength(6);
    expect(patterns(NXOS_STATEMENT_MARKERS)).toEqual(patterns(legacyNxosStatements));

    const sample = 'switchname example\nversion 10.4(5)\n';
    expect(selectedDecision(sample).spans.map(({ id }) => id)).toEqual(['version-parentheses']);
    expectPublicParity(sample);

    for (const mode of ['http', 'https', 'ssl']) {
      const config = `nxapi ${mode}\n`;
      expect(selectedDecision(config).spans.map(({ id }) => id)).toEqual([`nxapi-${mode}`]);
      expectPublicParity(config);
    }
  });

  test('retains cross-vendor precedence in either statement order', () => {
    const cases = [
      ['wlan ssid-profile "example"\n', 'interface 1/1/1\n', 'aruba-wlc/wlan-profile'],
      ['interface 1/1/1\n', '; J9729A Configuration Editor\n', 'aruba-aoscx/interface-slot-port'],
      ['timesync sntp\n', 'feature ospf\n', 'aruba-aosswitch/timesync-sntp'],
      ['switchname example\n', 'mlag configuration\n', 'cisco-nxos/shared-statements'],
    ] as const;
    for (const [first, second, expected] of cases) {
      for (const sample of [first + second, second + first]) {
        expect(selectedDecision(sample).id).toBe(expected);
        expectPublicParity(sample);
      }
    }
  });

  test('reports the accepted VLAN and member lines after a split preamble', () => {
    const preamble = '# inventory heading\r\n'.repeat(130);
    const config = preamble + ' tagged 3\r\nvlan 12\r\n description example\r\n untagged 2\r\n tagged 1\r\n';
    const vlan = config.indexOf('vlan 12');
    const member = config.indexOf('untagged 2');
    expect(selectedDecision(config).spans).toEqual([
      { id: 'vlan', start: vlan, end: vlan + 'vlan 12'.length },
      { id: 'untagged-member', start: member, end: member + 'untagged 2'.length },
    ]);
    const omitted = createDetectionSelector(rows, getVendor, new Set(['aruba-aosswitch/vlan-with-members']));
    expect(selectedDecision(config, omitted).id).toBe('aruba-aosswitch/indented-vlan-members');
    expectPublicParity(config);
  });

  test('keeps plain VLAN and IOS trunk commands outside the AOS-Switch marker', () => {
    const marker = arubaAosSwitchMarkers.find(({ id }) => id === 'aruba-aosswitch/vlan-with-members');
    if (!marker) throw new Error('Missing the AOS-Switch VLAN member marker');
    for (const sample of ['vlan 10\n description example\n', ' tagged 1\nvlan 10\n']) {
      const evidence: string[] = [];
      expect(marker.matches({ sample, lines: sample.split('\n'), footer: sample }, (id) => evidence.push(id))).toBe(false);
      expect(evidence).toEqual([]);
    }

    const ios = 'version 15.2\ninterface Ethernet1/0\n switchport trunk allowed vlan 10\n';
    expect(selectedDecision(ios).id).toBe('strong-ios');
    expectPublicParity(ios);
  });
});
