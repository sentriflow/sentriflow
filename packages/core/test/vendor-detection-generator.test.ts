import { describe, expect, test } from 'bun:test';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileOrdinarySelector } from '../../../scripts/generate-vendor-selector';
import { getVendor, NXOS_STATEMENT_MARKERS as legacyNxos } from '../src';
import { NXOS_STATEMENT_MARKERS } from '../src/parser/vendors/cisco-nxos-statements';
import { NXOS_STATEMENT_MARKERS as optionalNxos } from '../src/parser/vendors/cisco-nxos.markers';
import { afterShared, beforeShared, footer, leading } from '../src/parser/vendors/detectionOrdinary.generated';
import { createDetectionMarkers } from '../src/parser/vendors/detectionRegistry';
import { detectionSample } from '../src/parser/vendors/detectionSample';
import { outerDecisions, rankedDecisions } from './helpers/vendor-detection-witnesses';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const vendors = join(root, 'packages/core/src/parser/vendors');
const script = join(root, 'scripts/generate-vendor-selector.ts');
const artifact = 'detectionOrdinary.generated.ts';

function run(...args: string[]) {
  const result = Bun.spawnSync([process.execPath, script, ...args], { cwd: root });
  return { code: result.exitCode, error: result.stderr.toString() };
}

function withSources(action: (dir: string, output: string) => void) {
  const temp = mkdtempSync(join(tmpdir(), 'vendor-selector-'));
  try {
    const dir = join(temp, 'vendors');
    mkdirSync(dir);
    for (const name of readdirSync(vendors).filter((file) => file.endsWith('.markers.ts'))) {
      copyFileSync(join(vendors, name), join(dir, name));
    }
    action(dir, join(temp, artifact));
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

describe('ordinary vendor selector generation', () => {
  test('the checked-in module matches generation', () => {
    expect(run('--check')).toEqual({ code: 0, error: '' });
  });

  test('regenerates deterministic bytes and detects drift without writing', () => {
    withSources((dir, output) => {
      const args = ['--source-directory', dir, '--output', output];
      const missing = run(...args, '--check');
      expect(missing.code).toBe(1);
      expect(missing.error).toContain('missing');
      expect(existsSync(output)).toBe(false);

      expect(run(...args)).toEqual({ code: 0, error: '' });
      const first = readFileSync(output, 'utf8');
      expect(first).toBe(readFileSync(join(vendors, artifact), 'utf8'));
      expect(compileOrdinarySelector(dir)).toBe(first);
      writeFileSync(output, first + '// stale\n');
      const stale = run(...args, '--check');
      expect(stale.code).toBe(1);
      expect(stale.error).toContain('stale');
      expect(readFileSync(output, 'utf8')).toBe(first + '// stale\n');
    });
  }, 15_000);

  test.each([
    ["'cisco-nxos/feature', vendorId, 80", "'cisco-nxos/feature', vendorId, 81", 'Duplicate rank 81'],
    ["'cisco-nxos/feature', vendorId, 80", "'cisco-nxos/feature', vendorId, 59", 'Reserved rank 59'],
    ["'cisco-nxos/feature', vendorId, 80", "'cisco-nxos/feature', vendorId, 1", 'Reserved rank 1'],
    ["'cisco-nxos/feature', vendorId, 80", "'cisco-nxos/feature', vendorId, 167", 'Invalid rank 167'],
    ["'cisco-nxos/feature', vendorId, 80", "'cisco-nxos/vdc', vendorId, 80", 'Duplicate row ID cisco-nxos/vdc'],
    ["'cisco-nxos/feature', vendorId, 80", "'gate/xml', vendorId, 80", 'Reserved row ID gate/xml'],
    ["'cisco-nxos/feature', vendorId, 80", "'shared-junos-vyos-set', vendorId, 80", 'Reserved row ID shared-junos-vyos-set'],
    ["['cisco-nxos/feature', /^feature\\s+\\w+/m]", "['feature', new RegExp('feature')]", 'Unsupported pattern expression'],
    ["/^feature\\s+\\w+/m", "/^feature\\s+\\w+/gm", 'Stateful detection regex'],
    ["  sampleMarker('cisco-nxos/feature', vendorId, 80, ['cisco-nxos/feature', /^feature\\s+\\w+/m]),\n",
      '', 'Missing fixed rank 80'],
    ["statementIds[index] ?? 'cisco-nxos/shared-statements', pattern,",
      "statementIds[index] ?? 'cisco-nxos/shared-statements', /^replacement/,", 'Shared list must preserve each original pattern'],
  ])('reports invalid source fixture %#', (before, after, diagnostic) => {
    withSources((dir) => {
      const file = join(dir, 'cisco-nxos.markers.ts');
      const source = readFileSync(file, 'utf8');
      expect(source).toContain(before);
      writeFileSync(file, source.replace(before, after));
      const prefix = diagnostic.startsWith('Missing fixed rank') ? '' : 'cisco-nxos.markers.ts:.*';
      expect(() => compileOrdinarySelector(dir)).toThrow(new RegExp(prefix + diagnostic));
    });
  });

  test('rejects a capture statement that changes the deciding return', () => {
    withSources((dir) => {
      const file = join(dir, 'cumulus-linux.markers.ts');
      const source = readFileSync(file, 'utf8');
      writeFileSync(file, source.replace('/* @capture */ if (witness) {', '/* @capture */ if (witness) { return false;'));
      expect(() => compileOrdinarySelector(dir)).toThrow(
        /cumulus-linux\.markers\.ts:\d+:\d+ \[cumulus-linux\/[^,]+, rank 10\]: Capture statement changes matcher control flow/,
      );
    });
  });

  test.each([
    ['fortinet-fortigate', 'if (witness) editConfig = config;', 'if (editConfig) edit = -1;',
      /Capture guard must depend on the witness/],
    ['fortinet-fortigate', 'if (witness) editConfig = config;', 'if (witness) edit = -1;',
      /Capture writes outside witness state/],
    ['fortinet-fortigate', 'if (witness) editConfig = config;', "if (witness) endLine.compile('^other$');",
      /Unsupported capture call/],
    ['cumulus-linux', 'const bridgeVids =', 'let bridgeVids =', /Expected a stable module const/],
    ['cumulus-linux', 'const bridgePvid =', "bridgeVids.compile('^other$');\nconst bridgePvid =",
      /Unsupported executable module statement/],
    ['cumulus-linux', 'const bridgePvid =', "const alias = bridgeVids.compile('^other$');\nconst bridgePvid =",
      /Unsupported executable module initializer/],
    ['vyos-vyos', '  matchesPattern,\n', '',
      /Expected the canonical matchesPattern import/],
    ['cumulus-linux', 'compatibilityWeight, ', '', /Expected the canonical compatibilityWeight import/],
    ['fortinet-fortigate', 'if (witness) editConfig = config;', 'if (witness) { for (edit of [-1]) {} }',
      /Capture for-of must declare one local const/],
    ['cumulus-linux', "vendorId: 'cumulus-linux',\n    weight: compatibilityWeight(10),",
      "get vendorId() { return 'juniper-junos'; },\n    weight: compatibilityWeight(10),",
      /Expected a literal vendorId assignment or shorthand/],
  ] as const)('rejects unsupported source effects %#', (vendor, before, after, diagnostic) => {
    withSources((dir) => {
      const file = join(dir, vendor + '.markers.ts');
      const source = readFileSync(file, 'utf8');
      expect(source).toContain(before);
      writeFileSync(file, source.replace(before, () => after));
      expect(() => { compileOrdinarySelector(dir); })
        .toThrow(new RegExp(vendor + '\\.markers\\.ts:\\d+:\\d+.*' + diagnostic.source));
    });
  });

  test('validates a named label in a witness-only pattern', () => {
    withSources((dir) => {
      const file = join(dir, 'nokia-sros.markers.ts');
      const source = readFileSync(file, 'utf8');
      const pattern = "['quoted-key-brace', quotedOpener]";
      expect(source).toContain(pattern);
      writeFileSync(file, source.replace(pattern, '[invalidEvidenceLabel, quotedOpener]') +
        "\nfunction invalidEvidenceLabel(_match: RegExpExecArray): string { throw new Error('invalid label'); }\n");
      expect(() => { compileOrdinarySelector(dir); }).toThrow(/Capture statement changes matcher control flow/);
    });
  });

  test('emits only the Boolean stages and their lightweight imports', () => {
    const generated = readFileSync(join(vendors, artifact), 'utf8');
    expect([...generated.matchAll(/^export function (\w+)\(/gm)].map((match) => match[1]))
      .toEqual(['leading', 'footer', 'beforeShared', 'afterShared']);
    expect(generated).not.toMatch(/\.markers|detectionMarker|detectionRegistry|from '\.\/detect'|\bwitness\b|reportSamplePattern|samplePatternMatch/);
    for (const { id } of [...rankedDecisions, ...outerDecisions]) {
      expect(generated).not.toContain("'" + id + "'");
    }
  });

  test('the optional NX-OS rule and the generated stage share the lightweight regex list', () => {
    expect(optionalNxos).toBe(NXOS_STATEMENT_MARKERS);
    expect(NXOS_STATEMENT_MARKERS.map((pattern) => [pattern.source, pattern.flags]))
      .toEqual(legacyNxos.map((pattern) => [pattern.source, pattern.flags]));
    expect(NXOS_STATEMENT_MARKERS).toHaveLength(6);
  });
});

describe('generated fixed vendor stages', () => {
  const markers = [...createDetectionMarkers()].sort((a, b) => b.weight - a.weight);
  const inputs = [...rankedDecisions, ...outerDecisions].flatMap(({ witnesses }) => witnesses);
  for (const [title, start, end, invoke] of [
    ['leading', 2, 2, (input) => leading(input.sample)],
    ['footer', 3, 3, (input) => footer(input.footer)],
    ['before shared set', 4, 58, (input) => beforeShared(input.sample, input.lines)],
    ['after shared set', 60, 166, (input) => afterShared(input.sample, input.lines)],
  ] as const satisfies readonly (readonly [string, number, number,
    (input: { sample: string; lines: readonly string[]; footer: string }) => ReturnType<typeof leading>
  ])[]) {
    test(title + ' matches the ordered canonical predicates for every current witness', () => {
      const rows = markers.filter(({ weight }) => 167 - weight >= start && 167 - weight <= end);
      expect(rows).toHaveLength(end - start + 1);
      for (const { text } of inputs) {
        const sample = detectionSample(text);
        const input = { sample, lines: sample.split('\n'), footer: text.slice(-4000) };
        const row = rows.find((marker) => marker.matches(input));
        expect(invoke(input)).toBe(row ? getVendor(row.vendorId) : null);
      }
    });
  }
});
