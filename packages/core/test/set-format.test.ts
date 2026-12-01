// packages/core/test/set-format.test.ts
//
// Set-format (flat `set` command) support for brace-hierarchy vendors
// (JunOS, VyOS, PAN-OS). Rules select hierarchy nodes such as `system` or
// `interfaces`, so set commands must be rebuilt into the same hierarchy the
// brace display produces, otherwise rules silently never match.

import { describe, it, expect } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SchemaAwareParser, IncrementalParser, getVendor } from '../src';
import type { ConfigNode } from '../src/types/ConfigNode';
import { tokenizeSetCommand } from '../src/parser/setFormat';
import { compareAstStructure } from './helpers/ast-compare';
import { braceAstToSet } from './helpers/brace-to-set';
import {
  JUNIPER_JUNOS_FIXTURE_PAIRS,
  VYOS_FIXTURE_PAIRS,
  PALOALTO_PANOS_FIXTURE_PAIRS,
} from './helpers/fixture-pairs';

const PACKAGES_CORE = join(__dirname, '..');
const FIXTURES = join(PACKAGES_CORE, 'test', 'fixtures');

type BraceVendorId = 'juniper-junos' | 'vyos' | 'paloalto-panos';

function parse(text: string, vendorId: BraceVendorId): ConfigNode[] {
  return new SchemaAwareParser({ vendor: getVendor(vendorId) }).parse(text);
}

function find(nodes: ConfigNode[], id: string): ConfigNode | undefined {
  return nodes.find((n) => n.id === id);
}

function path(nodes: ConfigNode[], ...ids: string[]): ConfigNode | undefined {
  let current: ConfigNode | undefined;
  let level = nodes;
  for (const id of ids) {
    current = find(level, id);
    if (!current) return undefined;
    level = current.children;
  }
  return current;
}

const BRACE_SET_PAIRS = [
  ...JUNIPER_JUNOS_FIXTURE_PAIRS,
  ...VYOS_FIXTURE_PAIRS,
  ...PALOALTO_PANOS_FIXTURE_PAIRS,
];

// The AST equivalence of these pairs is checked in ast-equivalence.test.ts.
// Here: the committed set fixtures are exactly the brace fixtures flattened,
// and the round trip holds for them.
describe('Set-format fixture pairs (brace → set → AST)', () => {
  for (const pair of BRACE_SET_PAIRS) {
    it(`${pair.name}: set fixture is the flattened brace fixture`, () => {
      const vendor = pair.vendor as BraceVendorId;
      const braceAst = parse(readFileSync(join(PACKAGES_CORE, pair.indentedPath), 'utf-8'), vendor);
      const generated = braceAstToSet(braceAst, { expandLists: vendor === 'juniper-junos' });
      const committed = readFileSync(join(PACKAGES_CORE, pair.flatPath), 'utf-8').replace(/\r\n/g, '\n');
      expect(committed).toBe(generated);

      const comparison = compareAstStructure(braceAst, parse(generated, vendor));
      expect(comparison.differences).toEqual([]);
    });
  }
});

describe('Set-format detection and structure', () => {
  it('JunOS: set commands become the system > services hierarchy', () => {
    const ast = parse(
      ['set system host-name R1', 'set system services telnet', 'set system services ssh'].join('\n'),
      'juniper-junos'
    );
    const system = find(ast, 'system');
    expect(system?.type).toBe('section');
    expect(system?.children.map((c) => c.id)).toEqual(['host-name R1', 'services']);
    expect(path(ast, 'system', 'services')?.children.map((c) => c.id)).toEqual(['telnet', 'ssh']);
  });

  it('JunOS: named levels are grouped (interfaces > ge-0/0/0 > unit 0 > family inet > address)', () => {
    const ast = parse(
      'set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n',
      'juniper-junos'
    );
    const address = path(ast, 'interfaces', 'ge-0/0/0', 'unit 0', 'family inet', 'address 10.0.0.1/24');
    expect(address).toBeDefined();
    expect(address?.children).toHaveLength(0);
  });

  it('keeps the line numbers and text of the original set lines', () => {
    const text = [
      '## Last commit: 2026-01-01',
      'set version 21.4R1',
      '',
      'set system host-name R1',
      'set interfaces ge-0/0/0 description "Uplink to core"',
      'set system services telnet',
    ].join('\n');
    const ast = parse(text, 'juniper-junos');
    const system = find(ast, 'system');
    expect(system?.loc.startLine).toBe(3);
    const telnet = path(ast, 'system', 'services', 'telnet');
    expect(telnet?.loc.startLine).toBe(5);
    expect(telnet?.rawText).toBe('set system services telnet');
    const description = path(ast, 'interfaces', 'ge-0/0/0', 'description "Uplink to core"');
    expect(description?.loc.startLine).toBe(4);
  });

  it('honours startLine for snippets', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos'), startLine: 100 });
    const ast = parser.parse('set system host-name R1\nset system services telnet');
    expect(path(ast, 'system', 'services', 'telnet')?.loc.startLine).toBe(101);
  });

  it('reports the detected input format', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    parser.parse('set system host-name R1');
    expect(parser.getInputFormat()).toBe('set');
    parser.parse('system {\n    host-name R1;\n}');
    expect(parser.getInputFormat()).toBe('brace');
    expect(parser.getWarnings()).toHaveLength(0);
  });

  it('VyOS: single-quoted values are normalized like the brace display', () => {
    const ast = parse(
      [
        "set interfaces ethernet eth0 address '192.168.1.1/24'",
        "set interfaces ethernet eth0 description 'WAN Interface'",
      ].join('\n'),
      'vyos'
    );
    expect(path(ast, 'interfaces', 'ethernet eth0')?.children.map((c) => c.id)).toEqual([
      'address 192.168.1.1/24',
      'description "WAN Interface"',
    ]);
  });

  it('VyOS: existing set-commands fixture is fully structured', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('vyos') });
    const ast = parser.parse(readFileSync(join(FIXTURES, 'vyos/set-commands.txt'), 'utf-8'));
    expect(ast.map((n) => n.id)).toEqual([
      'interfaces',
      'system',
      'service',
      'firewall',
      'nat',
      'protocols',
      'vpn',
      'high-availability',
    ]);
    expect(ast.every((n) => n.type === 'section')).toBe(true);
    expect(parser.getWarnings()).toHaveLength(0);
    const rule10 = path(ast, 'firewall', 'name WAN_IN', 'rule 10');
    expect(rule10?.children.map((c) => c.id)).toEqual(['action accept', 'state']);
    expect(path(ast, 'system', 'login', 'user vyos', 'authentication')).toBeDefined();
  });

  it('PAN-OS: existing set-commands fixture is fully structured', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
    const ast = parser.parse(readFileSync(join(FIXTURES, 'paloalto-panos/set-commands.txt'), 'utf-8'));
    expect(ast.map((n) => n.id)).toEqual(['deviceconfig', 'network', 'zone', 'address', 'service', 'rulebase']);
    expect(parser.getWarnings()).toHaveLength(0);
    const rule = path(ast, 'rulebase', 'security', 'rules', 'allow-outbound');
    expect(rule?.children.map((c) => c.id)).toEqual([
      'from trust',
      'to untrust',
      'source internal-network',
      'destination any',
      'application web-browsing',
      'application ssl',
      'service application-default',
      'action allow',
      'log-end yes',
    ]);
    expect(path(ast, 'deviceconfig', 'system', 'login-banner "Authorized access only"')).toBeDefined();
  });

  it('JunOS: bracket lists in set commands stay one statement', () => {
    const ast = parse(
      'set firewall family inet filter F term T from icmp-type [ echo-request echo-reply ]\n',
      'juniper-junos'
    );
    const from = path(ast, 'firewall', 'family inet', 'filter F', 'term T', 'from');
    expect(from?.children.map((c) => c.id)).toEqual(['icmp-type [ echo-request echo-reply ]']);
  });
});

describe('Set-format warnings (never silently unstructured)', () => {
  it('reports lines that are not set commands and keeps them as top-level commands', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const ast = parser.parse(
      [
        'set system host-name R1',
        'set system services telnet',
        'deactivate system services telnet',
        'set system services ssh',
      ].join('\n')
    );
    expect(path(ast, 'system', 'services')?.children.map((c) => c.id)).toEqual(['telnet', 'ssh']);
    const warnings = parser.getWarnings();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.code).toBe('SET_FORMAT_UNSTRUCTURED_LINES');
    expect(warnings[0]?.lines).toEqual([2]);
    expect(warnings[0]?.message).toContain('set-format detected; 1 line(s) could not be structured');

    const orphan = ast.find((n) => n.type === 'virtual_root');
    expect(orphan?.children.map((c) => c.id)).toEqual(['deactivate system services telnet']);
  });

  it('reports set commands mixed into a brace-format configuration', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    parser.parse(['system {', '    host-name R1;', '}', 'set system services telnet'].join('\n'));
    expect(parser.getInputFormat()).toBe('brace');
    const warnings = parser.getWarnings();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.code).toBe('SET_LINES_IN_BRACE_FORMAT');
    expect(warnings[0]?.lines).toEqual([3]);
  });

  it('clears warnings between parses', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    parser.parse('set system host-name R1\ndelete system services');
    expect(parser.getWarnings()).toHaveLength(1);
    parser.parse('set system host-name R1');
    expect(parser.getWarnings()).toHaveLength(0);
  });
});

describe('IncrementalParser with set-format input', () => {
  it('re-parses the whole document when a set command changes', () => {
    const incremental = new IncrementalParser({ vendor: getVendor('juniper-junos') });
    const lines = [
      'set system host-name R1',
      'set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24',
      'set system services ssh',
      'set interfaces ge-0/0/1 description uplink',
    ];
    incremental.parse('doc', lines.join('\n'), 1);

    lines[2] = 'set system services telnet';
    const ast = incremental.parse('doc', lines.join('\n'), 2);

    expect(incremental.getLastStats()?.fullParse).toBe(true);
    expect(incremental.getLastStats()?.fullParseReason).toBe('set_format');
    expect(ast.map((n) => n.id)).toEqual(['system', 'interfaces']);
    expect(path(ast, 'system', 'services')?.children.map((c) => c.id)).toEqual(['telnet']);
  });
});

describe('tokenizeSetCommand', () => {
  it('keeps double-quoted strings and bracket lists as single tokens', () => {
    expect(tokenizeSetCommand('set a description "two words" members [ x  y ]')).toEqual([
      'set',
      'a',
      'description',
      '"two words"',
      'members',
      '[ x y ]',
    ]);
  });

  it('unquotes single-quoted values when requested', () => {
    expect(tokenizeSetCommand("set a b '10.0.0.1/24' c 'two words'", true)).toEqual([
      'set',
      'a',
      'b',
      '10.0.0.1/24',
      'c',
      '"two words"',
    ]);
    expect(tokenizeSetCommand("set a b 'x'", false)).toEqual(['set', 'a', 'b', "'x'"]);
  });
});
