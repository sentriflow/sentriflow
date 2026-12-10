import { describe, expect, test } from 'bun:test';
import * as core from '../src';
import { cumulusLinuxMarkers } from '../src/parser/vendors/cumulus-linux.markers';
import { createDetectionSelector, type DetectionObservation } from '../src/parser/vendors/detect';
import { compatibilityWeight, matchesPattern, type DetectionMarker } from '../src/parser/vendors/detectionMarker';
import { mikrotikRouterOsMarkers } from '../src/parser/vendors/mikrotik-routeros.markers';
import { high, outerDecisions, rankedDecisions, type DetectionTuple } from './fixtures/vendor-detection-witnesses';

const representativeIds = new Set([
  'cumulus-linux/bridge-vids-and-pvid',
  'cumulus-linux/frr-config',
  'mikrotik-routeros/interface-path',
]);
const markers = [...mikrotikRouterOsMarkers, ...cumulusLinuxMarkers].filter(({ id }) => representativeIds.has(id));
const selector = createDetectionSelector(markers, core.getVendor);
const covered = rankedDecisions.filter(({ id, vendor }) => vendor === null || representativeIds.has(id));
const competing = 'frr version 9.1\n/interface ethernet\n';

function expectDetection(text: string, expected: DetectionTuple): void {
  const { vendor, confidence, reason } = selector.withConfidence(text);
  expect({ vendor: vendor?.id ?? null, confidence, reason, fallbackVendor: selector.compatible(text).id }).toEqual(expected);
  expect(selector.withConfidence(text)).toEqual(core.detectVendorWithConfidence(text));
  expect(selector.compatible(text)).toBe(core.detectVendor(text));
}

describe('the internal ranked vendor selector', () => {
  test('pins ranks, weights and canonical vendors for implemented rows', () => {
    const rankInventory = rankedDecisions.map(({ id, rank, vendor }) => [id, compatibilityWeight(rank), vendor]);
    expect(new Set(rankInventory.map((row) => row[1])).size).toBe(166);
    expect(rankInventory[0]).toEqual(['xml-terminal', 166, null]);
    expect(rankInventory[58]).toEqual(['shared-junos-vyos-set', 108, null]);
    expect(selector.markers.map(({ id, weight, vendorId }) => [id, weight, vendorId])).toEqual(
      rankedDecisions.flatMap(({ id, rank, vendor }) => (
        vendor !== null && representativeIds.has(id) ? [[id, compatibilityWeight(rank), vendor]] : []
      )),
    );
    expect('createDetectionSelector' in core).toBe(false);
    expect(() => createDetectionSelector([...markers, ...markers], core.getVendor)).toThrow('Duplicate vendor detection marker');
    const first = markers[0];
    if (!first) throw new Error('Expected a representative marker');
    expect(() => createDetectionSelector([{ ...first, weight: compatibilityWeight(59) }], core.getVendor))
      .toThrow('Invalid vendor detection weight');
  });

  test('reserves every central decision ID before applying omissions', () => {
    const first = markers[0];
    if (!first) throw new Error('Expected a representative marker');
    const gates = [...covered.filter(({ vendor }) => vendor === null), ...outerDecisions];
    for (const { id } of gates) {
      const collision = { ...first, id };
      expect(() => createDetectionSelector([collision], core.getVendor, new Set([id])))
        .toThrow('Reserved vendor detection ID: ' + id);
    }

    const omitted = createDetectionSelector(markers, core.getVendor, new Set(['no-marker']));
    const observations: DetectionObservation[] = [];
    expect(omitted.withConfidence('', (event) => observations.push(event)).vendor).toBeNull();
    expect(observations.map(({ id, selected }) => ({ id, selected }))).toEqual([{ id: 'no-marker', selected: true }]);
  });

  for (const { id, witnesses } of [...covered, ...outerDecisions]) {
    for (const { name, text, expected, firstDecision } of witnesses) {
      test(id + ' reaches ' + firstDecision + ' on ' + name, () => {
        expectDetection(text, expected);
        const events: DetectionObservation[] = [];
        const traced = selector.withConfidence(text, (event) => events.push(event));
        expect(traced).toEqual(selector.withConfidence(text));
        const selected = events.filter((event) => event.selected);
        const gatedNoMatch = id === 'unshared-set-tail' && expected.vendor === null;
        expect(selected.map((event) => event.id)).toEqual([gatedNoMatch ? 'no-marker' : firstDecision]);
        if (gatedNoMatch) {
          expect(events.map((event) => [event.id, event.selected])).toEqual([
            ['unshared-set-tail', false],
            ['no-marker', true],
          ]);
        }
      });
    }
  }

  test('the three isolated representative witnesses become unknown when their row is omitted', () => {
    for (const row of covered.filter(({ vendor }) => vendor !== null)) {
      const witness = row.witnesses[0];
      if (!witness) throw new Error('Expected a representative witness for ' + row.id);
      const omitted = createDetectionSelector(markers, core.getVendor, new Set([row.id]));
      const events: DetectionObservation[] = [];
      expect(omitted.withConfidence(witness.text, (event) => events.push(event)).vendor).toBeNull();
      expect(events.filter(({ selected }) => selected).map(({ id }) => id)).toEqual(['no-marker']);
    }
    const omitted = createDetectionSelector(markers, core.getVendor, new Set(['cumulus-linux/frr-config']));
    expect(omitted.compatible(competing)).toBe(core.MikroTikRouterOSSchema);
    expect(selector.compatible(competing)).toBe(core.CumulusLinuxSchema);
  });

  test('a meaningful rank perturbation reverses overlapping choices', () => {
    const perturbed = markers.map((marker) => {
      if (marker.id === 'mikrotik-routeros/interface-path') return { ...marker, weight: compatibilityWeight(15) };
      if (marker.id === 'cumulus-linux/frr-config') return { ...marker, weight: compatibilityWeight(16) };
      return marker;
    });
    const reordered = createDetectionSelector(perturbed, core.getVendor);
    expect(reordered.compatible(competing)).toBe(core.MikroTikRouterOSSchema);
    expect(reordered.compatible('/interface ethernet\nfrr version 9.1\n')).toBe(core.MikroTikRouterOSSchema);
    expect(selector.compatible(competing)).toBe(core.CumulusLinuxSchema);
  });

  test('both ordinary modes stop at the first eligible row without a witness sink', () => {
    const attempted: string[] = [];
    const observed = markers.map((marker): DetectionMarker => ({
      ...marker,
      matches(input, witness) {
        expect(witness).toBeUndefined();
        attempted.push(marker.id);
        return marker.matches(input, witness);
      },
    }));
    const instrumented = createDetectionSelector(observed, core.getVendor);
    for (const select of [instrumented.compatible, instrumented.withConfidence]) {
      attempted.length = 0;
      select(competing);
      expect(attempted).toEqual(['cumulus-linux/bridge-vids-and-pvid', 'cumulus-linux/frr-config']);
    }
    attempted.length = 0;
    instrumented.withConfidence('<?xml version="1.0"?><sample/>');
    instrumented.withConfidence('ASA Version 9.16\n' + competing);
    expect(attempted).toEqual([]);
  });

  test('unsupported veto and XML terminal null are independent from compatibility defaults', () => {
    const nvue = '- set:\n    system:\n      hostname: example\n';
    const veto = nvue + competing;
    expect(selector.withConfidence(veto)).toEqual(core.detectVendorWithConfidence(veto));
    expect(selector.withConfidence(veto).vendor).toBeNull();
    expect(selector.compatible(veto)).toBe(core.CumulusLinuxSchema);

    const xml = '<?xml version="1.0"?>\n<sample>\n' + competing + '</sample>\n';
    const omitted = createDetectionSelector(markers, core.getVendor, new Set(['xml-terminal']));
    expect(selector.compatible(xml)).toBe(core.CiscoIOSSchema);
    expect(omitted.compatible(xml)).toBe(core.CumulusLinuxSchema);
  });

  test('reports both compound participants at physical offsets after a split preamble', () => {
    const preamble = '# inventory heading\r\n'.repeat(135);
    const config = preamble + '  bridge-vids 10\r\n  bridge-pvid 10\r\n' + competing;
    const events: DetectionObservation[] = [];
    const expected = rankedDecisions.find(({ id }) => id === 'cumulus-linux/bridge-vids-and-pvid')?.witnesses[0]?.expected;
    if (!expected) throw new Error('Expected the Cumulus bridge witness');
    expectDetection(config, expected);
    selector.withConfidence(config, (event) => events.push(event));
    expect(events).toEqual([{
      id: 'cumulus-linux/bridge-vids-and-pvid',
      vendorId: 'cumulus-linux',
      weight: compatibilityWeight(10),
      selected: true,
      spans: [
        { id: 'bridge-vids', start: preamble.length + 2, end: preamble.length + 13 },
        { id: 'bridge-pvid', start: preamble.length + 20, end: preamble.length + 31 },
      ],
    }]);
  });

  test('maps the footer and selected tail match back to original offsets', () => {
    const footer = /\/\/ vyos-config-version:/;
    const marker: DetectionMarker = {
      id: 'vyos/version-footer',
      vendorId: 'vyos',
      weight: compatibilityWeight(3),
      matches(input, witness) { return matchesPattern(input.footer, footer, 'vyos-footer', witness, 'footer'); },
    };
    const withFooter = createDetectionSelector([...markers, marker], core.getVendor);
    const text = 'system {\n host-name example;\n}\n# ' + 'x'.repeat(5000) + '\n// vyos-config-version: "example"\n';
    const observations: DetectionObservation[] = [];
    expect(withFooter.withConfidence(text, (event) => observations.push(event))).toEqual(core.detectVendorWithConfidence(text));
    const start = text.indexOf('//');
    expect(observations.at(0)?.spans).toEqual([{ id: 'vyos-footer', start, end: start + 23 }]);

    const setPrefix = 'set system host-name example\n'.repeat(100);
    const tail = setPrefix + 'set version 23.4R1\nset interfaces ethernet eth0 address dhcp\n';
    observations.length = 0;
    expect(selector.withConfidence(tail, (event) => observations.push(event))).toEqual(core.detectVendorWithConfidence(tail));
    expect(observations.at(0)?.spans).toEqual([
      { id: 'shared-system', start: 0, end: 'set system'.length },
      { id: 'junos-set-version', start: setPrefix.length, end: setPrefix.length + 'set version'.length },
    ]);
  });

  for (const { id, line, sampleId, sampleLength } of [
    { id: 'shared-junos-vyos-set', line: 'set system host-name example', sampleId: 'shared-system', sampleLength: 'set system'.length },
    { id: 'unshared-set-tail', line: 'set example setting', sampleId: 'sample-set-statement', sampleLength: 'set'.length },
  ]) {
    test(id + ' preserves the matched VyOS alternative and its raw span', () => {
      const prefix = (line + '\r\n').repeat(100);
      for (const [command, argument, constituent] of [
        ['set interfaces ethernet', 'eth0 address dhcp', 'vyos-ethernet-interface'],
        ['set interfaces  ethernet', 'eth0 address dhcp', 'vyos-ethernet-interface'],
        ['set interfaces\tethernet', 'eth0 address dhcp', 'vyos-ethernet-interface'],
        ['set interfaces\u00a0ethernet', 'eth0 address dhcp', 'vyos-ethernet-interface'],
        ['set service\tssh', 'port 22', 'vyos-set-specific'],
      ] as const) {
        const text = prefix + command + ' ' + argument + '\r\nset version 23.4R1\r\n';
        expectDetection(text, high('vyos'));
        for (const detect of [selector.withConfidence, selector.compatible]) {
          const events: DetectionObservation[] = [];
          detect(text, (event) => events.push(event));
          expect(events.map((event) => ({ id: event.id, spans: event.spans }))).toEqual([{
            id,
            spans: [
              { id: sampleId, start: 0, end: sampleLength },
              { id: constituent, start: prefix.length, end: prefix.length + command.length },
            ],
          }]);
        }
      }
    });
  }
});
