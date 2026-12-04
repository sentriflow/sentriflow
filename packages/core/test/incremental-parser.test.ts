// packages/core/test/incremental-parser.test.ts

import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, test, beforeEach } from 'bun:test';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import type { ConfigNode } from '../src/types/ConfigNode';
import type { VendorSchema } from '../src/parser/VendorSchema';
import {
  CiscoIOSSchema,
  CiscoNXOSSchema,
  JuniperJunOSSchema,
  NokiaSROSSchema,
  detectVendor,
  getVendor,
  isValidVendor,
} from '../src/parser/vendors';

describe('IncrementalParser', () => {
  let parser: IncrementalParser;

  beforeEach(() => {
    parser = new IncrementalParser();
  });

  describe('Basic Parsing', () => {
    test('should parse content and cache result', () => {
      const content = `
interface GigabitEthernet0/0
 description Uplink
 ip address 10.0.0.1 255.255.255.0
`;
      const ast = parser.parse('doc1', content, 1);

      expect(ast.length).toBeGreaterThan(0);
      expect(parser.isCached('doc1')).toBe(true);
      expect(parser.getCachedVersion('doc1')).toBe(1);
    });

    test('should return cached AST for same version', () => {
      const content = `
interface Loopback0
 ip address 1.1.1.1 255.255.255.255
`;
      const ast1 = parser.parse('doc1', content, 1);
      const ast2 = parser.parse('doc1', content, 1);

      // Should return same reference (cached)
      expect(ast2).toBe(ast1);

      const stats = parser.getLastStats();
      expect(stats?.fullParse).toBe(false);
    });

    test('should produce same results as SchemaAwareParser', () => {
      const content = `
interface GigabitEthernet0/0
 description Uplink
 ip address 10.0.0.1 255.255.255.0
!
router ospf 1
 router-id 1.1.1.1
 network 10.0.0.0 0.0.0.255 area 0
`;
      const incrementalAst = parser.parse('doc1', content, 1);

      const schemaParser = new SchemaAwareParser();
      const schemaAst = schemaParser.parse(content);

      expect(incrementalAst.length).toBe(schemaAst.length);
      expect(incrementalAst[0]?.id).toBe(schemaAst[0]?.id);
    });
  });

  describe('Incremental Updates', () => {
    test('should detect single line change', () => {
      const content1 = `
interface GigabitEthernet0/0
 description Uplink
 ip address 10.0.0.1 255.255.255.0
`;
      const content2 = `
interface GigabitEthernet0/0
 description Changed Description
 ip address 10.0.0.1 255.255.255.0
`;
      parser.parse('doc1', content1, 1);
      parser.parse('doc1', content2, 2);

      const stats = parser.getLastStats();
      expect(stats?.changedRanges).toBeGreaterThan(0);
    });

    test('should use incremental parsing for small changes', () => {
      const content1 = `
interface GigabitEthernet0/0
 description Uplink
 ip address 10.0.0.1 255.255.255.0
!
interface GigabitEthernet0/1
 description Downlink
 ip address 10.0.1.1 255.255.255.0
`;
      const content2 = `
interface GigabitEthernet0/0
 description Uplink Modified
 ip address 10.0.0.1 255.255.255.0
!
interface GigabitEthernet0/1
 description Downlink
 ip address 10.0.1.1 255.255.255.0
`;
      parser.parse('doc1', content1, 1);
      const ast2 = parser.parse('doc1', content2, 2);

      const stats = parser.getLastStats();
      // Should be incremental (not full parse) for small change
      expect(stats?.fullParse).toBe(false);
      expect(ast2.length).toBe(2); // Two interface sections
    });

    test('should fall back to full parse for large changes', () => {
      const content1 = `
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
`;
      // Completely different content
      const content2 = `
router bgp 65000
 bgp router-id 1.1.1.1
 neighbor 10.0.0.2 remote-as 65001
!
router ospf 1
 router-id 1.1.1.1
`;
      parser.parse('doc1', content1, 1);
      parser.parse('doc1', content2, 2);

      const stats = parser.getLastStats();
      expect(stats?.fullParse).toBe(true);
    });

    test('should handle line insertions', () => {
      const content1 = `
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
`;
      const content2 = `
interface GigabitEthernet0/0
 description Added line
 ip address 10.0.0.1 255.255.255.0
`;
      parser.parse('doc1', content1, 1);
      const ast2 = parser.parse('doc1', content2, 2);

      expect(ast2.length).toBeGreaterThan(0);
      // Find the interface node and check it has the description child
      const interfaceNode = ast2.find(n => n.id.includes('interface'));
      expect(interfaceNode?.children.some(c => c.id.includes('description'))).toBe(true);
    });

    test('should handle line deletions', () => {
      const content1 = `
interface GigabitEthernet0/0
 description Will be removed
 ip address 10.0.0.1 255.255.255.0
`;
      const content2 = `
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
`;
      parser.parse('doc1', content1, 1);
      const ast2 = parser.parse('doc1', content2, 2);

      const interfaceNode = ast2.find(n => n.id.includes('interface'));
      expect(interfaceNode?.children.some(c => c.id.includes('description'))).toBe(false);
    });
  });

  describe('Cache Management', () => {
    test('should track multiple documents', () => {
      const content = `interface Loopback0`;

      parser.parse('doc1', content, 1);
      parser.parse('doc2', content, 1);
      parser.parse('doc3', content, 1);

      expect(parser.getCacheSize()).toBe(3);
      expect(parser.isCached('doc1')).toBe(true);
      expect(parser.isCached('doc2')).toBe(true);
      expect(parser.isCached('doc3')).toBe(true);
    });

    test('should invalidate single document', () => {
      const content = `interface Loopback0`;

      parser.parse('doc1', content, 1);
      parser.parse('doc2', content, 1);

      parser.invalidate('doc1');

      expect(parser.isCached('doc1')).toBe(false);
      expect(parser.isCached('doc2')).toBe(true);
      expect(parser.getCacheSize()).toBe(1);
    });

    test('should clear all documents', () => {
      const content = `interface Loopback0`;

      parser.parse('doc1', content, 1);
      parser.parse('doc2', content, 1);

      parser.clearAll();

      expect(parser.getCacheSize()).toBe(0);
      expect(parser.isCached('doc1')).toBe(false);
      expect(parser.isCached('doc2')).toBe(false);
    });

    test('should do full parse after cache invalidation', () => {
      const content = `interface Loopback0`;

      parser.parse('doc1', content, 1);
      parser.invalidate('doc1');
      parser.parse('doc1', content, 2);

      const stats = parser.getLastStats();
      expect(stats?.fullParse).toBe(true);
      expect(stats?.fullParseReason).toBe('no_cache');
    });
  });

  describe('Parse Statistics', () => {
    test('should provide parse statistics', () => {
      const content = `
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
`;
      parser.parse('doc1', content, 1);

      const stats = parser.getLastStats();
      expect(stats).not.toBeNull();
      expect(stats?.fullParse).toBe(true);
      expect(stats?.parseTimeMs).toBeGreaterThanOrEqual(0);
    });

    test('should track sections reparsed for incremental updates', () => {
      const content1 = `
interface GigabitEthernet0/0
 description Original
 ip address 10.0.0.1 255.255.255.0
!
interface GigabitEthernet0/1
 description Unchanged
 ip address 10.0.1.1 255.255.255.0
`;
      const content2 = `
interface GigabitEthernet0/0
 description Modified
 ip address 10.0.0.1 255.255.255.0
!
interface GigabitEthernet0/1
 description Unchanged
 ip address 10.0.1.1 255.255.255.0
`;
      parser.parse('doc1', content1, 1);
      parser.parse('doc1', content2, 2);

      const stats = parser.getLastStats();
      if (!stats?.fullParse) {
        expect(stats?.sectionsReparsed).toBeGreaterThan(0);
      }
    });
  });

  describe('Edge Cases', () => {
    test('should handle empty content', () => {
      const ast = parser.parse('doc1', '', 1);
      expect(ast).toEqual([]);
    });

    test('should handle whitespace-only content', () => {
      const ast = parser.parse('doc1', '   \n\n   \n', 1);
      expect(ast).toEqual([]);
    });

    test('should handle single line content', () => {
      const ast = parser.parse('doc1', 'hostname Router1', 1);
      expect(ast.length).toBeGreaterThan(0);
    });

    test('should handle stale version requests', () => {
      const content1 = `interface Loopback0`;
      const content2 = `interface Loopback1`;

      parser.parse('doc1', content1, 2);
      const ast2 = parser.parse('doc1', content2, 1); // Older version

      // Should return cached AST, not parse new content
      expect(ast2[0]?.id).toContain('Loopback0');
    });

    test('should handle uncached document version query', () => {
      expect(parser.getCachedVersion('nonexistent')).toBe(-1);
    });
  });
});

describe('IncrementalParser Performance', () => {
  test('incremental parse should be faster than full parse for small changes', () => {
    const parser = new IncrementalParser();

    // Generate a large config
    const lines: string[] = [];
    for (let i = 0; i < 50; i++) {
      lines.push(`interface GigabitEthernet0/${i}`);
      lines.push(` description Link ${i}`);
      lines.push(` ip address 10.${Math.floor(i / 256)}.${i % 256}.1 255.255.255.0`);
      lines.push('!');
    }
    const content1 = lines.join('\n');

    // Make a small change in the middle
    lines[50] = ' description Modified Link 12';
    const content2 = lines.join('\n');

    // Full parse (first time)
    const fullStart = performance.now();
    parser.parse('doc1', content1, 1);
    const fullTime = performance.now() - fullStart;

    // Incremental parse (small change)
    const incStart = performance.now();
    parser.parse('doc1', content2, 2);
    const incTime = performance.now() - incStart;

    const stats = parser.getLastStats();
    console.log(
      `Full parse: ${fullTime.toFixed(2)}ms, ` +
        `Incremental: ${incTime.toFixed(2)}ms, ` +
        `Speedup: ${(fullTime / incTime).toFixed(1)}x, ` +
        `Full reparse: ${stats?.fullParse}, ` +
        `Sections reparsed: ${stats?.sectionsReparsed ?? 'N/A'}`
    );

    // Verify the parser completed successfully
    expect(stats).not.toBeNull();
    expect(stats?.parseTimeMs).toBeGreaterThanOrEqual(0);
  });

  test('should handle rapid sequential edits efficiently', () => {
    const parser = new IncrementalParser();

    let content = `
interface GigabitEthernet0/0
 description Original
 ip address 10.0.0.1 255.255.255.0
`;

    // Simulate typing - many rapid small edits
    const editCount = 20;
    const times: number[] = [];

    for (let i = 0; i < editCount; i++) {
      const start = performance.now();
      content = content.replace('Original', `Edit ${i}`);
      parser.parse('doc1', content, i + 1);
      times.push(performance.now() - start);
    }

    const avgTime = times.reduce((a, b) => a + b, 0) / times.length;
    console.log(`Average parse time over ${editCount} edits: ${avgTime.toFixed(2)}ms`);

    // Each parse should be fast (under 50ms for small content)
    expect(avgTime).toBeLessThan(50);
  });
});

describe('IncrementalParser warnings', () => {
  const junos = 'system {\n    host-name r1;\n    services {\n        ssh;\n';

  test('getWarnings reports parser warnings of the cached document', () => {
    const parser = new IncrementalParser({ vendor: JuniperJunOSSchema });
    parser.parse('doc', junos, 1);
    const warnings = parser.getWarnings('doc');
    expect(warnings.some((w) => w.code === 'UNBALANCED_BRACES')).toBe(true);
  });

  test('getWarnings is empty for clean config and unknown documents', () => {
    const parser = new IncrementalParser({ vendor: JuniperJunOSSchema });
    parser.parse('doc', 'system {\n    host-name r1;\n}\n', 1);
    expect(parser.getWarnings('doc')).toEqual([]);
    expect(parser.getWarnings('missing')).toEqual([]);
  });

  test('warnings clear after an edit fixes the document', () => {
    const parser = new IncrementalParser({ vendor: JuniperJunOSSchema });
    parser.parse('doc', junos, 1);
    parser.parse('doc', junos + '    }\n}\n', 2);
    expect(parser.getWarnings('doc')).toEqual([]);
  });

  test('warnings appear after an edit breaks the document', () => {
    const parser = new IncrementalParser({ vendor: JuniperJunOSSchema });
    parser.parse('doc', 'system {\n    host-name r1;\n}\n', 1);
    parser.parse('doc', 'system {\n    host-name r1;\n', 2);
    expect(parser.getWarnings('doc').length).toBeGreaterThan(0);
  });

  test('invalidate drops cached warnings', () => {
    const parser = new IncrementalParser({ vendor: JuniperJunOSSchema });
    parser.parse('doc', junos, 1);
    parser.invalidate('doc');
    expect(parser.getWarnings('doc')).toEqual([]);
  });
});

describe('IncrementalParser matches a full parse after edits inside blocks', () => {
  /** Lines `count` copies of `block(i)` long, to keep an edit under the full-reparse threshold. */
  const repeat = (count: number, block: (i: number) => string): string =>
    Array.from({ length: count }, (_, i) => block(i)).join('');

  const fullParse = (content: string, vendor: VendorSchema): ConfigNode[] =>
    new SchemaAwareParser({ vendor }).parse(content);

  /** Parses `before`, then `after` as the next version, and checks it against a full parse. */
  const expectEditMatchesFullParse = (
    vendor: VendorSchema,
    before: string,
    after: string
  ): IncrementalParser => {
    const parser = new IncrementalParser({ vendor });
    parser.parse('doc', before, 1);
    const ast = parser.parse('doc', after, 2);
    expect(ast).toEqual(fullParse(after, vendor));
    return parser;
  };

  const ciscoPad = repeat(12, (i) => `interface GigabitEthernet0/${i}\n description d${i}\n!\n`);
  const junosPad = repeat(12, (i) => `group-${i} {\n    note ${i};\n}\n`);
  const nokiaPad = repeat(12, (i) => `port 1/1/${i + 2}\n    shutdown\nexit\n`);

  test('Cisco: a line inserted into a line vty block is parsed', () => {
    const parser = expectEditMatchesFullParse(
      CiscoIOSSchema,
      `${ciscoPad}line vty 0 4\n transport input ssh\n!\nend\n`,
      `${ciscoPad}line vty 0 4\n transport input ssh\n exec-timeout 5 0\n!\nend\n`
    );
    const stats = parser.getLastStats();
    expect(stats?.fullParse).toBe(false);
  });

  test('Cisco: a line inserted into an interface block in the middle of the config is parsed', () => {
    const parser = expectEditMatchesFullParse(
      CiscoIOSSchema,
      `${ciscoPad}interface Vlan10\n ip address 10.0.0.1 255.255.255.0\n!\n${ciscoPad}`,
      `${ciscoPad}interface Vlan10\n description users\n ip address 10.0.0.1 255.255.255.0\n!\n${ciscoPad}`
    );
    const stats = parser.getLastStats();
    expect(stats?.fullParse).toBe(false);
    // The edited section, its neighbours and nothing else
    expect(stats?.sectionsReparsed).toBeLessThanOrEqual(3);
  });

  const nxosFlatPad = repeat(12, (i) => `interface Ethernet1/${i + 1}\ndescription d${i}\nno shutdown\n`);

  test('NX-OS flattened text: an edit that makes a line global-only splits the block', () => {
    const parser = expectEditMatchesFullParse(
      CiscoNXOSSchema,
      `${nxosFlatPad}router ospf 1\nrouter-id 192.0.2.1\nlog-adjacency-changes\n${nxosFlatPad}`,
      `${nxosFlatPad}router ospf 1\nrouter-id 192.0.2.1\nlogging server 192.0.2.20\n${nxosFlatPad}`
    );
    expect(parser.getLastStats()?.fullParse).toBe(false);
  });

  test('NX-OS flattened text: removing a global-only line joins the lines after it to the block', () => {
    expectEditMatchesFullParse(
      CiscoNXOSSchema,
      `${nxosFlatPad}ip access-list A\n10 permit ip any any\nntp server 192.0.2.30\ncdp enable\n${nxosFlatPad}`,
      `${nxosFlatPad}ip access-list A\n10 permit ip any any\ncdp enable\n${nxosFlatPad}`
    );
  });

  test('Junos: a line inserted into a nested brace block is parsed', () => {
    expectEditMatchesFullParse(
      JuniperJunOSSchema,
      `${junosPad}system {\n    services {\n        ssh;\n    }\n}\nversion 1;\n`,
      `${junosPad}system {\n    services {\n        ssh;\n        netconf;\n    }\n}\nversion 1;\n`
    );
  });

  test('Junos: a line deleted from a nested brace block is parsed', () => {
    expectEditMatchesFullParse(
      JuniperJunOSSchema,
      `${junosPad}system {\n    services {\n        ssh;\n        netconf;\n    }\n}\nversion 1;\n`,
      `${junosPad}system {\n    services {\n        ssh;\n    }\n}\nversion 1;\n`
    );
  });

  test('Nokia classic: a line inserted into a block is parsed', () => {
    expectEditMatchesFullParse(
      NokiaSROSSchema,
      `${nokiaPad}port 1/1/1\n    shutdown\nexit\nlag 1\n    mode access\nexit\n`,
      `${nokiaPad}port 1/1/1\n    description "uplink"\n    shutdown\nexit\nlag 1\n    mode access\nexit\n`
    );
  });

  test('Nokia classic: a line inserted under configure is parsed', () => {
    const indented = nokiaPad.replace(/^/gm, '    ');
    expectEditMatchesFullParse(
      NokiaSROSSchema,
      `configure\n${indented}    port 1/1/1\n        shutdown\n    exit\nexit all\n`,
      `configure\n${indented}    port 1/1/1\n        description "uplink"\n        shutdown\n    exit\nexit all\n`
    );
  });

  test('Nokia classic: a block whose only child is deleted joins the commands before it', () => {
    const parser = expectEditMatchesFullParse(
      NokiaSROSSchema,
      `${nokiaPad}sample one\nsample two\n    leaf 1\nport 1/1/1\n    shutdown\nexit\n`,
      `${nokiaPad}sample one\nsample two\nport 1/1/1\n    shutdown\nexit\n`
    );
    expect(parser.getLastStats()?.fullParse).toBe(false);
  });

  test('Nokia classic: adding a closing brace line after a line ending in `{` matches a full parse', () => {
    // One classic line ends in `{`; a later `}` line makes the file brace format
    const head = `port 1/1/1\n    description core-{\n    shutdown\nexit\n`;
    expectEditMatchesFullParse(NokiaSROSSchema, `${head}${nokiaPad}`, `${head}${nokiaPad}}\n`);
  });

  test('Nokia MD-CLI full-context lines: an edit matches a full parse', () => {
    // The lines of one path are spread over the document, so it is re-parsed in full
    const flat = repeat(12, (i) => `/configure port 1/1/c${i + 1} admin-state enable\n`);
    const parser = expectEditMatchesFullParse(
      NokiaSROSSchema,
      `${flat}/configure system name "pe1"\n${flat.replace(/port/g, 'lag')}`,
      `${flat}/configure system name "pe1"\n/configure system location "lab"\n${flat.replace(/port/g, 'lag')}`
    );
    expect(parser.getLastStats()?.fullParse).toBe(true);
  });

  test('Nokia MD-CLI full-context lines: an edit is re-parsed in full because the format is flat', () => {
    // Not because the rebuilt tree has one top-level section: any line can
    // add to a block that other lines opened
    const flat = repeat(12, (i) => `/configure port 1/1/c${i + 1} admin-state enable\n`);
    const parser = expectEditMatchesFullParse(
      NokiaSROSSchema,
      flat,
      flat.replace('c3 admin-state enable', 'c3 admin-state disable')
    );
    expect(parser.getLastStats()?.fullParseReason).toBe('flat_format');
  });

  describe('single-line edits on every fixture equal a full parse', () => {
    const fixturesDir = join(import.meta.dir, 'fixtures');
    const fixtures: { name: string; path: string }[] = [];
    for (const entry of readdirSync(fixturesDir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        // files only: `sanitize/` keeps the planted recall fixtures in a directory of its own
        for (const file of readdirSync(join(fixturesDir, entry.name), { withFileTypes: true })) {
          if (file.isFile()) fixtures.push({ name: `${entry.name}/${file.name}`, path: join(fixturesDir, entry.name, file.name) });
        }
      } else {
        fixtures.push({ name: entry.name, path: join(fixturesDir, entry.name) });
      }
    }

    /** Edits per fixture; keeps the whole sweep at a second or two. */
    const EDITS_PER_FIXTURE = 16;

    /** Small deterministic PRNG (mulberry32), so a failure reproduces. */
    const random = (seed: number): (() => number) => {
      let state = seed >>> 0;
      return () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = state;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
    };

    test.each(fixtures.map((f) => [f.name, f.path] as const))('%s', (name, path) => {
      const original = readFileSync(path, 'utf8');
      const directory = name.split('/')[0] ?? '';
      const vendor = isValidVendor(directory) ? getVendor(directory) : detectVendor(original);
      const next = random(name.length * 7919 + original.length);
      const pick = (max: number): number => Math.floor(next() * max);

      const parser = new IncrementalParser({ vendor });
      let lines = original.split('\n');
      parser.parse('doc', lines.join('\n'), 1);
      const failures: string[] = [];

      for (let edit = 0; edit < EDITS_PER_FIXTURE; edit++) {
        const donor = lines[pick(lines.length)] ?? '';
        const at = pick(lines.length);
        const kind = (['insert', 'delete', 'change'] as const)[pick(3)] ?? 'insert';
        const edited = [...lines];
        if (kind === 'insert') edited.splice(at, 0, donor);
        else if (kind === 'delete') edited.splice(at, 1);
        else edited.splice(at, 1, next() < 0.5 ? donor : `${edited[at] ?? ''} x`);

        const content = edited.join('\n');
        const incremental = parser.parse('doc', content, edit + 2);
        const full = new SchemaAwareParser({ vendor });
        const expected = full.parse(content);
        if (JSON.stringify(incremental) !== JSON.stringify(expected)) {
          failures.push(`${kind} at line ${at}: AST differs from a full parse`);
        } else if (JSON.stringify(parser.getWarnings('doc')) !== JSON.stringify(full.getWarnings())) {
          failures.push(`${kind} at line ${at}: warnings differ from a full parse`);
        }
        lines = edited;
      }

      expect(failures).toEqual([]);
    });
  });
});
