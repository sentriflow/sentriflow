import { expect, test } from 'bun:test';
import { detectVendor, detectVendorWithConfidence, getVendor } from '../src';
import { cumulusLinuxMarkers } from '../src/parser/vendors/cumulus-linux.markers';
import { createDetectionSelector, type DetectionObservation } from '../src/parser/vendors/detect';
import { compatibilityWeight } from '../src/parser/vendors/detectionMarker';
import { detectionSample } from '../src/parser/vendors/detectionSample';
import { fortinetFortiGateMarkers } from '../src/parser/vendors/fortinet-fortigate.markers';
import { mikrotikRouterOsMarkers } from '../src/parser/vendors/mikrotik-routeros.markers';
import { paloAltoPanosMarkers } from '../src/parser/vendors/paloalto-panos.markers';
import { rankedDecisions } from './helpers/vendor-detection-witnesses';

const markers = [...cumulusLinuxMarkers, ...mikrotikRouterOsMarkers, ...fortinetFortiGateMarkers, ...paloAltoPanosMarkers];
const audited = rankedDecisions.filter(({ rank }) => rank >= 5 && rank <= 46);
const selector = createDetectionSelector(markers, getVendor);

test('Stream A contains the exact 42 ranked decisions and their canonical vendors', () => {
  expect(audited).toHaveLength(42);
  const expected = audited.map(({ id, vendor, rank }) => {
    if (vendor === null) throw new Error('Expected a fixed vendor for ' + id);
    return [id, vendor, compatibilityWeight(rank)];
  });
  expect(selector.markers.map(({ id, vendorId, weight }) => [id, vendorId, weight])).toEqual(expected);
});

for (const { id, witnesses } of audited) {
  test(id + ' matches its audited inputs and reports the deciding constituents', () => {
    const row = markers.find((marker) => marker.id === id);
    if (!row) throw new Error('Missing ranked marker ' + id);
    for (const { text, markers: constituentIds, firstDecision } of witnesses) {
      const sample = detectionSample(text);
      const input = { sample, lines: sample.split('\n'), footer: text.slice(-4000) };
      expect(row.matches(input)).toBe(true);
      const own: string[] = [];
      expect(row.matches(input, (id, region, start, end) => {
        own.push(id);
        expect(region).toBe('sample');
        expect(sample.slice(start, end)).toBe(sample.slice(start, end).trim());
        expect(start).toBeLessThan(end);
      })).toBe(true);
      expect(own).toEqual([...constituentIds]);

      const observations: DetectionObservation[] = [];
      expect(selector.withConfidence(text, (event) => observations.push(event))).toEqual(detectVendorWithConfidence(text));
      expect(selector.compatible(text)).toBe(detectVendor(text));
      expect(observations.filter(({ selected }) => selected).map(({ id }) => id)).toEqual([firstDecision]);
    }
  });
}

test('suppressing the path and properties row distinguishes a redundant scheduler witness from an independent path', () => {
  const id = 'mikrotik-routeros/path-and-properties';
  const suppressed = createDetectionSelector(markers, getVendor, new Set([id]));
  const decisions: string[] = [];
  const record = ({ id, selected }: DetectionObservation): void => {
    if (selected) decisions.push(id);
  };
  const scheduler = '/system scheduler\nadd name=example interval=1d\n';
  const independent = '/sample\nadd name=example interval=1d\n';
  for (const text of [scheduler, independent]) {
    expect(selector.withConfidence(text, record).vendor?.id).toBe('mikrotik-routeros');
  }
  expect(suppressed.withConfidence(scheduler, record).vendor?.id).toBe('mikrotik-routeros');
  expect(suppressed.withConfidence(independent, record).vendor).toBeNull();
  expect(decisions).toEqual([id, id, 'mikrotik-routeros/system-path', 'no-marker']);
});

test('multi-line helpers preserve the actual legacy participants and their source offsets', () => {
  const cases = [
    {
      text: 'config sample initial\n edit example\nconfig sample later\n next\nend',
      winner: 'fortinet-fortigate/config-edit-next',
      parts: [
        ['config', 'config sample', 'config sample initial'],
        ['edit', 'edit', 'edit example'],
        ['next', 'next'],
      ],
    },
    {
      text: 'end\nconfig sample active\n set example value',
      winner: 'fortinet-fortigate/config-set-end',
      parts: [
        ['config', 'config sample', 'config sample active'],
        ['set', 'set example', 'set example value'],
        ['end', 'end'],
      ],
    },
    {
      text: 'network {\n}\nnetwork  {\n zone example ethernet1/1 {\n}\n}',
      winner: 'paloalto-panos/network-contents',
      parts: [
        ['network', 'network  {'],
        ['zone', 'zone', 'zone example ethernet1/1 {'],
      ],
    },
  ] as const;
  const preamble = '# inventory heading\n'.repeat(130);
  for (const { text, winner, parts } of cases) {
    const config = preamble + text + '\n';
    const events: DetectionObservation[] = [];
    expect(selector.withConfidence(config, (event) => events.push(event))).toEqual(detectVendorWithConfidence(config));
    expect(events.map(({ id }) => id)).toEqual([winner]);
    expect(events[0]?.spans).toEqual(parts.map(([id, evidence, anchor = evidence]) => {
      const start = config.indexOf(anchor);
      return { id, start, end: start + evidence.length };
    }));
  }
});

test('declined compound rows report no evidence from partial matches', () => {
  for (const [id, sample] of [
    ['mikrotik-routeros/path-and-properties', 'add name=example interval=1d\n'],
    ['fortinet-fortigate/config-edit-next', 'config sample\n edit example\nend\n next\n'],
    ['fortinet-fortigate/config-set-end', 'config sample\n set example value\n'],
    ['paloalto-panos/network-contents', 'network {\n}\nzone outside\n'],
  ] as const) {
    const marker = markers.find((row) => row.id === id);
    if (!marker) throw new Error('Missing compound marker ' + id);
    const observed: string[] = [];
    expect(marker.matches({ sample, lines: sample.split('\n'), footer: '' }, (id) => observed.push(id))).toBe(false);
    expect(observed).toEqual([]);
  }
});

test('sample-only rows leave the lazy line and footer regions untouched', () => {
  const lineRanks = new Set([36, 37, 39, 43, 44]);
  for (const { id, rank, witnesses } of audited) {
    if (lineRanks.has(rank)) continue;
    const marker = markers.find((row) => row.id === id);
    const first = witnesses[0];
    if (!marker || !first) throw new Error('Missing representative for ' + id);
    const sample = detectionSample(first.text);
    expect(marker.matches({
      sample,
      get lines(): readonly string[] { throw new Error('Sample-only row read lines'); },
      get footer(): string { throw new Error('Sample-only row read footer'); },
    })).toBe(true);
  }
});

test('ordered alternatives report the deciding pattern even when its input text stands later', () => {
  for (const [text, id, witness, raw] of [
    ['iface swp2 inet manual\nauto swp1\n', 'cumulus-linux/swp-interface', 'auto-swp', 'auto swp1'],
    ['/user group\n/user\n', 'mikrotik-routeros/user-path', 'user-root', '/user'],
    ['service integrated-vtysh-config\nfrr defaults datacenter\n', 'cumulus-linux/frr-config', 'frr-defaults', 'frr defaults'],
  ] as const) {
    const decisions: DetectionObservation[] = [];
    selector.withConfidence(text, (event) => decisions.push(event));
    expect(decisions.map((event) => event.id)).toEqual([id]);
    const start = text.lastIndexOf(raw);
    expect(decisions[0]?.spans).toEqual([{ id: witness, start, end: start + raw.length }]);
  }
});
