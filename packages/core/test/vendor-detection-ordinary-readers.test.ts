import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileDetectionReaders } from '../../../scripts/generate-detection-readers';
import {
  detectionSample as ordinarySample,
  matchSetFormVendor as ordinarySetForm,
} from '../src/parser/vendors/detectionReaders.generated';
import { detectionSample } from '../src/parser/vendors/detectionSample';
import { JUNOS_SET_MARKER, matchSetFormVendor, VYOS_SET_MARKERS } from '../src/parser/vendors/detectionSetForm';
import { outerDecisions, rankedDecisions } from './fixtures/vendor-detection-witnesses';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const script = join(root, 'scripts/generate-detection-readers.ts');
const vendors = join(root, 'packages/core/src/parser/vendors');
const artifact = 'detectionReaders.generated.ts';
const source = (name: string) => readFileSync(join(vendors, name), 'utf8');

function run(...args: string[]) {
  const { exitCode, stderr } = Bun.spawnSync([process.execPath, script, ...args], { cwd: root });
  return { code: exitCode, error: stderr.toString() };
}

describe('ordinary reader generation', () => {
  test('checks the tracked output and detects drift without writing', () => {
    expect(run('--check')).toEqual({ code: 0, error: '' });
    const temp = mkdtempSync(join(tmpdir(), 'vendor-readers-'));
    try {
      const output = join(temp, artifact);
      const args = ['--output', output];
      const missing = run(...args, '--check');
      expect(missing.code).toBe(1);
      expect(missing.error).toContain('missing');
      expect(existsSync(output)).toBe(false);
      expect(run(...args)).toEqual({ code: 0, error: '' });
      const generated = readFileSync(output, 'utf8');
      expect(generated).toBe(readFileSync(join(vendors, artifact), 'utf8'));
      expect(compileDetectionReaders(source)).toBe(generated);
      writeFileSync(output, generated + '// stale\n');
      const stale = run(...args, '--check');
      expect(stale.code).toBe(1);
      expect(stale.error).toContain('stale');
      expect(readFileSync(output, 'utf8')).toBe(generated + '// stale\n');
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  }, 15_000);

  test.each([
    ['onSegment?.(0, 0, sample.length);', 'const observe = onSegment;\n    observe?.(0, 0, sample.length);',
      'Observer uses must be standalone optional calls'],
    ['onSegment?.(0, 0, sample.length);', 'if (sample) onSegment?.(0, 0, sample.length);',
      'Observer uses must be standalone optional calls'],
    ['onSegment?.(0, 0, sample.length);', '{ const onSegment = undefined; }',
      'Observer uses must be standalone optional calls'],
    ['onSegment?.(0, 0, sample.length);', 'onSegment?.(0, 0, sample.trim().length);',
      'Unsupported observer arguments'],
    ['onSegment?:', 'onSegment:', 'Expected a text argument and the final optional observer'],
  ])('rejects unsupported observer form %#', (before, after, diagnostic) => {
    const sample = source('detectionSample.ts');
    expect(sample).toContain(before);
    expect(() => {
      compileDetectionReaders((name) => name === 'detectionSample.ts'
        ? sample.replace(before, () => after)
        : source(name));
    }).toThrow(new RegExp('detectionSample\\.ts:\\d+:\\d+: ' + diagnostic));
  });

  test.each([
    [(sample: string) => 'const Math = { max: () => 0 };\n' + sample, 'Unsupported canonical module binding Math'],
    [(sample: string) => sample.replace('Math.max(start, 0) + DETECTION_SAMPLE', 'Math.max(start, 0) + SET_FORM_SCAN'),
      'Unsupported reader dependency SET_FORM_SCAN'],
    [(sample: string) => sample.replace('export function wholeLines', 'function wholeLines'),
      'Reader dependency must remain exported: wholeLines'],
  ] as const)('rejects unsupported dependency provenance %#', (adapt, diagnostic) => {
    const sample = source('detectionSample.ts');
    expect(() => {
      compileDetectionReaders((name) => name === 'detectionSample.ts' ? adapt(sample) : source(name));
    }).toThrow(new RegExp('detectionSample\\.ts:\\d+:\\d+: ' + diagnostic));
  });
});

describe('ordinary reader output and optional evidence', () => {
  test('both readers agree across the current witness matrix', () => {
    for (const { witnesses } of [...rankedDecisions, ...outerDecisions]) {
      for (const { text } of witnesses) {
        expect(ordinarySample(text)).toBe(detectionSample(text));
        expect(ordinarySetForm(text)).toBe(matchSetFormVendor(text));
      }
    }
  });

  test('sample segments preserve original CRLF positions across a retained header and body', () => {
    const preamble = '# line\r\n'.repeat(260);
    const body = 'set system host-name example\r\n';
    const segments: number[][] = [];
    const canonical = detectionSample(preamble + body, (...segment) => segments.push(segment));
    expect(canonical).toBe(preamble.slice(0, 2000) + '\n' + body);
    expect(ordinarySample(preamble + body)).toBe(canonical);
    expect(segments).toEqual([[0, 0, 2000], [preamble.length, 2001, body.length]]);
  });

  test('sample drops short partial lines and respects the inclusive preamble boundary', () => {
    const complete = 'hostname '.padEnd(1995, 'x') + '\n';
    expect(ordinarySample(complete + 'short partial')).toBe(complete);

    const preamble = '#'.padEnd(256 * 1024 - 2, 'x');
    const body = 'hostname example\n';
    for (const [padding, retained] of [['', '\n' + body], ['x', '']] as const) {
      const text = preamble + padding + '\r\n' + body;
      const expected = preamble.slice(0, 2000) + retained;
      expect(ordinarySample(text)).toBe(expected);
      expect(detectionSample(text)).toBe(expected);
    }
  });

  test('set-form selection keeps the first winning pattern and its physical line', () => {
    const prefix = '# comment\r\n';
    const vyos = 'set interfaces ethernet eth0 address dhcp';
    const junos = 'set version 23.4R1';
    for (const [line, remainder, vendor, pattern] of [
      [vyos + '\r', '\n' + junos, 'vyos', VYOS_SET_MARKERS[0]],
      [junos, '\n' + vyos, 'juniper-junos', JUNOS_SET_MARKER],
      [junos, '', 'juniper-junos', JUNOS_SET_MARKER],
    ] as const) {
      const text = prefix + line + remainder;
      const matches: unknown[][] = [];
      expect(ordinarySetForm(text)).toBe(vendor);
      expect(matchSetFormVendor(text, (...match) => matches.push(match))).toBe(vendor);
      expect(matches).toHaveLength(1);
      expect(matches[0]?.slice(0, 3)).toEqual([vendor, prefix.length, line]);
      expect(matches[0]?.[3]).toBe(pattern);
    }
  });

  test('set-form selection retains the 256-unit line and 1 MiB scan limits', () => {
    const accepted = 'set ' + ' '.repeat(244) + 'version 23.4R1';
    const tooWide = 'set ' + ' '.repeat(245) + 'version 23.4R1';
    const last = 'set version ';
    const scan = '#'.padEnd(1024 * 1024 - last.length - 1, 'x');
    for (const [text, expected] of [
      [accepted, 'juniper-junos'],
      [tooWide, null],
      [scan + '\n' + last + '23.4R1', 'juniper-junos'],
      [scan + 'x\n' + last + '23.4R1', null],
    ] as const) {
      expect(ordinarySetForm(text)).toBe(expected);
      expect(matchSetFormVendor(text)).toBe(expected);
    }
  });
});
