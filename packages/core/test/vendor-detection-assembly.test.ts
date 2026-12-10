import { describe, expect, test } from 'bun:test';
import { detectVendor, detectVendorWithConfidence, getVendor, NXOS_STATEMENT_MARKERS } from '../src';
import { NXOS_STATEMENT_MARKERS as sharedNxosStatements } from '../src/parser/vendors/cisco-nxos-statements';
import { createDetectionSelector, type DetectionObservation } from '../src/parser/vendors/detect';
import { compatibilityWeight, type DetectionMarker } from '../src/parser/vendors/detectionMarker';
import { createDetectionMarkers } from '../src/parser/vendors/detectionRegistry';
import { detectionSample } from '../src/parser/vendors/detectionSample';
import { outerDecisions, rankedDecisions } from './fixtures/vendor-detection-witnesses';

const detectionMarkers = createDetectionMarkers();
const selector = createDetectionSelector(detectionMarkers, getVendor);
const fixed = new Map(selector.markers.map((marker) => [marker.id, marker]));

function observe(text: string, candidate = selector): DetectionObservation[] {
  const observations: DetectionObservation[] = [];
  candidate.withConfidence(text, (observation) => observations.push(observation));
  return observations;
}

function expectSourceSpan(text: string, start: number, end: number): void {
  expect(start).toBeGreaterThanOrEqual(0);
  expect(end).toBeLessThanOrEqual(text.length);
  expect(text.slice(start, end).trim()).not.toBe('');
}

describe('the complete ranked detection table', () => {
  test('preserves both public detector function names', () => {
    expect([detectVendor.name, detectVendorWithConfidence.name]).toEqual(['detectVendor', 'detectVendorWithConfidence']);
  });

  test('the public NX-OS statement list uses the six canonical regular expressions', () => {
    expect(NXOS_STATEMENT_MARKERS).toBe(sharedNxosStatements);
    expect(NXOS_STATEMENT_MARKERS).toHaveLength(6);
  });

  test('pins all fixed rows, canonical vendors, and the two central ranks', () => {
    expect(fixed.size).toBe(164);
    expect(selector.markers.map(({ id, vendorId, weight }) => [id, vendorId, weight])).toEqual(
      rankedDecisions.flatMap(({ id, rank, vendor }) => vendor === null ? [] : [[id, vendor, compatibilityWeight(rank)]]),
    );
    for (const { rank, id, vendor, witnesses } of rankedDecisions) {
      if (vendor !== null) continue;
      const witness = witnesses.find(({ firstDecision }) => firstDecision === id);
      if (!witness) throw new Error('Missing conditional witness for ' + id);
      expect(observe(witness.text).map((event) => [event.id, event.weight])).toEqual([[id, compatibilityWeight(rank)]]);
    }
  });

  for (const { id, witnesses } of [...rankedDecisions, ...outerDecisions]) {
    for (const [index, witness] of witnesses.entries()) {
      test(id + ' witness ' + (index + 1) + ' (' + witness.name + ')', () => {
        const marker = fixed.get(id);
        if (marker) {
          // Test ownership directly, including alternatives whose public
          // winner is a different, earlier-ranked marker.
          const sample = detectionSample(witness.text);
          const input = { sample, lines: sample.split('\n'), footer: witness.text.slice(-4000) };
          const evidence: string[] = [];
          expect(marker.matches(input)).toBe(true);
          expect(marker.matches(input, (name, region, start, end) => {
            expectSourceSpan(region === 'source' ? witness.text : input[region], start, end);
            evidence.push(name);
          })).toBe(true);
          expect(evidence).toEqual([...witness.markers]);
        }

        const result = selector.withConfidence(witness.text);
        const fallback = selector.compatible(witness.text);
        const { vendor, confidence, reason } = result;
        expect({ vendor: vendor?.id ?? null, confidence, reason, fallbackVendor: fallback.id }).toEqual(witness.expected);
        expect(result).toEqual(detectVendorWithConfidence(witness.text));
        expect(fallback).toBe(detectVendor(witness.text));
        expect(fallback).toBe(getVendor(witness.expected.fallbackVendor));
        if (witness.expected.vendor) expect(vendor).toBe(getVendor(witness.expected.vendor));

        const events = observe(witness.text);
        const noTailMarker = id === 'unshared-set-tail' && witness.expected.vendor === null;
        expect(events.filter(({ selected }) => selected).map((event) => event.id))
          .toEqual([noTailMarker ? 'no-marker' : witness.firstDecision]);

        const ownedEvent = events.find((event) => event.id === id);
        if (ownedEvent) {
          const expected = id === 'no-marker' ? [] : [...witness.markers];
          expect(ownedEvent.spans.map((span) => span.id)).toEqual(expected);
        }
        for (const { spans } of events) {
          for (const { start, end } of spans) expectSourceSpan(witness.text, start, end);
        }
      });
    }

    if (!fixed.has(id)) continue;
    test('isolates the omission of ' + id + ' for each owning witness', () => {
      const omitted = createDetectionSelector(detectionMarkers, getVendor, new Set([id]));
      const owning = witnesses.filter(({ firstDecision }) => firstDecision === id);
      expect(owning.length).toBeGreaterThan(0);
      for (const witness of owning) {
        const [winner] = observe(witness.text, omitted).filter(({ selected }) => selected);
        expect(winner).toBeDefined();
        expect(winner?.id).not.toBe(id);
        expect(winner?.vendorId ?? null).toBe(omitted.withConfidence(witness.text).vendor?.id ?? null);
      }
    });
  }

  test('retains the reviewed omission successors in the complete registry', () => {
    const outcomes = [
      [25, 28, '/system scheduler\nadd name=example interval=5m\n'],
      [47, 59, 'set interfaces ethernet eth0 address dhcp\n'],
      [58, 'unshared-set-tail', 'set version 23.4R1\n'],
      [133, 140, 'port 1/1/1\n admin-state enable # example\n'],
      [4, 137, ' sap 1/1/1:10\n'],
      [75, 76, 'vlan 10\n tagged 1\n exit\n'],
      [85, 'strong-ios', 'version 10.4(5)\n'],
      [120, 121, 'router isis\nspbm 1 b-vid 4051-4052\n'],
    ] as const;
    function idAt(rank: number): string {
      const row = rankedDecisions[rank - 1];
      if (!row) throw new Error('Missing reviewed rank ' + rank);
      return row.id;
    }
    for (const [rank, successor, text] of outcomes) {
      const id = idAt(rank);
      const omitted = createDetectionSelector(detectionMarkers, getVendor, new Set([id]));
      const expectedId = typeof successor === 'number' ? idAt(successor) : successor;
      const vendor = rank === 85 ? 'cisco-ios' : fixed.get(id)?.vendorId;
      expect(observe(text).find((event) => event.selected)?.id).toBe(id);
      const selected = observe(text, omitted).find((event) => event.selected);
      expect([selected?.id, selected?.vendorId]).toEqual([expectedId, vendor]);
    }
  });

  test('stops ordinary predicate work at the actual early winner without building evidence', () => {
    const attempts: string[] = [];
    const instrumented: DetectionMarker[] = detectionMarkers.map((marker) => ({
      ...marker,
      matches(input, witness) {
        expect(witness).toBeUndefined();
        attempts.push(marker.id);
        return marker.matches(input, witness);
      },
    }));
    const candidate = createDetectionSelector(instrumented, getVendor);
    const cases = [
      ['<?xml version="1.0"?><sample/>', 0],
      ['/configure system name "example"\n', 1],
      ['// vyos-config-version: "example"\n', 2],
      ['frr version 9.1\n/interface ethernet\n', 14],
      ['set system host-name example\n', 57],
      ['return\n', 164],
    ] as const;
    for (const detect of [candidate.withConfidence, candidate.compatible]) {
      for (const [text, count] of cases) {
        attempts.length = 0;
        detect(text);
        expect(attempts).toHaveLength(count);
      }
    }
    attempts.length = 0;
    candidate.withConfidence('ASA Version 9.16\n');
    expect(attempts).toEqual([]);
  });
});
