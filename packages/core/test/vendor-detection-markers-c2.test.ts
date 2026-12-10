import { expect, test } from 'bun:test';
import { detectVendor, detectVendorWithConfidence, getVendor } from '../src';
import { createDetectionSelector, type DetectionObservation } from '../src/parser/vendors/detect';
import { compatibilityWeight, type DetectionMarker } from '../src/parser/vendors/detectionMarker';
import { detectionSample } from '../src/parser/vendors/detectionSample';
import { extremeExosMarkers } from '../src/parser/vendors/extreme-exos.markers';
import { extremeVossMarkers } from '../src/parser/vendors/extreme-voss.markers';
import { huaweiVrpMarkers } from '../src/parser/vendors/huawei-vrp.markers';
import { rankedDecisions } from './helpers/vendor-detection-witnesses';

const rows: readonly DetectionMarker[] = [...extremeExosMarkers, ...extremeVossMarkers, ...huaweiVrpMarkers];
const audited = rankedDecisions.filter(({ rank }) => (rank >= 102 && rank <= 131) || (rank >= 147 && rank <= 166));
const selector = createDetectionSelector(rows, getVendor);

test('Stream C2 has all fifty ordered decision weights and canonical vendors', () => {
  expect(audited).toHaveLength(50);
  const expected = audited.map(({ id, rank, vendor }) => {
    if (!vendor) throw new Error('Expected a fixed vendor for ' + id);
    return [id, compatibilityWeight(rank), vendor];
  });
  expect(selector.markers.map(({ id, weight, vendorId }) => [id, weight, vendorId])).toEqual(expected);
});

for (const { id, witnesses } of audited) {
  test(id + ' preserves the legacy choice and its witnessed alternatives', () => {
    const row = rows.find((entry) => entry.id === id);
    if (!row) throw new Error('Missing ranked marker ' + id);
    const suppressed = createDetectionSelector(rows, getVendor, new Set([id]));
    for (const { text, firstDecision, markers } of witnesses) {
      const sample = detectionSample(text);
      const input = { sample, lines: sample.split('\n'), footer: text.slice(-4000) };
      expect(row.matches(input)).toBe(true);
      const ids: string[] = [];
      expect(row.matches(input, (constituent, region, start, end) => {
        ids.push(constituent);
        expect(region).toBe('sample');
        expect(start).toBeLessThan(end);
        const matched = sample.slice(start, end);
        expect(matched).toBe(matched.trim());
      })).toBe(true);
      expect(ids).toEqual([...markers]);
      const events: DetectionObservation[] = [];
      expect(selector.withConfidence(text, (event) => events.push(event))).toEqual(detectVendorWithConfidence(text));
      expect(selector.compatible(text)).toBe(detectVendor(text));
      expect(events.filter(({ selected }) => selected).map(({ id }) => id)).toEqual([firstDecision]);
      const after: DetectionObservation[] = [];
      suppressed.withConfidence(text, (event) => after.push(event));
      expect(after.filter(({ selected }) => selected).some((event) => event.id === id)).toBe(false);
    }
  });
}

test('a compound witness uses the active header and its actual matching body', () => {
  const cases = [
    {
      text: 'router isis\nordinary header\nrouter isis 1\n! comment\nspbm 2 b-vid 4051-4052\n',
      decision: 'extreme-voss/router-isis-spbm',
      parts: [['router-isis', 'router isis', 'router isis 1'], ['spbm', 'spbm 2', 'spbm 2 b-vid 4051-4052']],
    },
    {
      text: 'aaa\nordinary header\naaa \t\n# comment\n authorization-scheme sample\n',
      decision: 'huawei-vrp/aaa-block',
      parts: [['aaa', 'aaa'], ['authorization-scheme', 'authorization-scheme', 'authorization-scheme sample']],
    },
  ] as const;
  const preamble = '# inventory note\r\n'.repeat(145);
  for (const { text, decision, parts } of cases) {
    const source = preamble + text.replaceAll('\n', '\r\n');
    const events: DetectionObservation[] = [];
    expect(selector.withConfidence(source, (event) => events.push(event))).toEqual(detectVendorWithConfidence(source));
    expect(events.map(({ id }) => id)).toEqual([decision]);
    expect(events[0]?.spans).toEqual(parts.map(([id, raw, anchor = raw]) => {
      const start = source.lastIndexOf(anchor);
      return { id, start, end: start + raw.length };
    }));
  }
});

test('declined block roles emit no evidence', () => {
  for (const [id, sample] of [
    ['extreme-voss/router-isis-spbm', 'router isis\nexit\n spbm 2\n'],
    ['extreme-voss/router-isis-spbm', 'router isis spbm 2\n'],
    ['huawei-vrp/aaa-block', 'aaa\nquit\n authentication-scheme sample\n'],
    ['huawei-vrp/aaa-block', 'aaa\nlocal-user sample privilege 1\n'],
  ] as const) {
    const row = rows.find((entry) => entry.id === id);
    if (!row) throw new Error('Missing block marker ' + id);
    const clues: string[] = [];
    expect(row.matches({ sample, lines: sample.split('\n'), footer: '' }, (name) => clues.push(name))).toBe(false);
    expect(clues).toEqual([]);
  }
});

test('global order is independent of source order and an omitted row can reveal a same-vendor row', () => {
  const lines = ['create vlan example tag 10', 'vlan create 20 type spbm-bvlan', 'sysname sample'];
  for (const order of [lines, [...lines].reverse()]) {
    const text = order.join('\n');
    const outputs = [
      selector,
      createDetectionSelector(rows, getVendor, new Set(['extreme-exos/create-vlan'])),
      createDetectionSelector(rows, getVendor, new Set(['extreme-exos/create-vlan', 'extreme-voss/vlan-create'])),
    ];
    const selected: string[] = [];
    for (const output of outputs) output.withConfidence(text, ({ id, selected: winner }) => { if (winner) selected.push(id); });
    expect(selected).toEqual(['extreme-exos/create-vlan', 'extreme-voss/vlan-create', 'huawei-vrp/sysname']);
  }
  const overlap = 'router isis\nspbm 1 b-vid 4051-4052\n';
  const observations: string[] = [];
  const suppressed = createDetectionSelector(rows, getVendor, new Set(['extreme-voss/router-isis-spbm']));
  expect(selector.withConfidence(overlap, ({ id }) => observations.push(id)).vendor?.id).toBe('extreme-voss');
  expect(suppressed.withConfidence(overlap, ({ id }) => observations.push(id)).vendor?.id).toBe('extreme-voss');
  expect(observations).toEqual(['extreme-voss/router-isis-spbm', 'extreme-voss/spbm-settings']);
});
