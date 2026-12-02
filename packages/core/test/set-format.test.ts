// packages/core/test/set-format.test.ts
//
// Set-format (flat `set` command) support for brace-hierarchy vendors
// (JunOS, VyOS, PAN-OS). Rules select hierarchy nodes such as `system` or
// `interfaces`, so set commands must be rebuilt into the same hierarchy the
// brace display produces, otherwise rules silently never match.

import { describe, it, expect } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SchemaAwareParser, IncrementalParser, getVendor, MAX_LINE_LENGTH } from '../src';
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

  it('JunOS: single-statement containers stay blocks, NTP servers stay one statement', () => {
    const ast = parse(
      [
        'set system internet-options no-source-quench',
        'set system ports console log-out-on-disconnect',
        'set system services web-management http',
        'set system tacplus-server 192.0.2.10 secret "$9$abc"',
        'set system ntp server 192.0.2.1 key 1',
        'set system ntp authentication-key 1 type sha256 value "$9$abc"',
        'set chassis redundancy graceful-switchover',
      ].join('\n'),
      'juniper-junos'
    );
    expect(path(ast, 'system', 'internet-options', 'no-source-quench')).toBeDefined();
    expect(path(ast, 'system', 'ports', 'console', 'log-out-on-disconnect')).toBeDefined();
    expect(path(ast, 'system', 'services', 'web-management', 'http')).toBeDefined();
    expect(path(ast, 'system', 'tacplus-server')?.children.map((c) => c.id)).toEqual(['192.0.2.10']);
    expect(path(ast, 'system', 'ntp')?.children.map((c) => c.id)).toEqual([
      'server 192.0.2.1 key 1',
      'authentication-key 1 type sha256 value "$9$abc"',
    ]);
    expect(path(ast, 'chassis', 'redundancy', 'graceful-switchover')).toBeDefined();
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
  it('reports lines that cannot be applied and keeps them as top-level commands', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const ast = parser.parse(
      [
        'set system host-name R1',
        'set system services telnet',
        'rename system services telnet to ssh',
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
    expect(orphan?.children.map((c) => c.id)).toEqual(['rename system services telnet to ssh']);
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

  describe('`set` as a block keyword is not a set command (gecko#80)', () => {
    const VYOS_ROUTE_MAP = [
      'policy {',
      '    route-map EXPORT {',
      '        rule 10 {',
      '            action permit',
      '            set {',
      '                local-preference 200',
      '                community "65000:100"',
      '            }',
      '        }',
      '        rule 20 {',
      '            action permit',
      '            set { metric 50 }',
      '        }',
      '    }',
      '}',
    ].join('\n');

    it('VyOS route-map `set { }` blocks raise no warning and stay structured', () => {
      const parser = new SchemaAwareParser({ vendor: getVendor('vyos') });
      const ast = parser.parse(VYOS_ROUTE_MAP);
      expect(parser.getInputFormat()).toBe('brace');
      expect(parser.getWarnings()).toEqual([]);
      const rule10 = path(ast, 'policy', 'route-map EXPORT', 'rule 10', 'set');
      expect(rule10?.children.map((c) => c.id)).toEqual([
        'local-preference 200',
        'community "65000:100"',
      ]);
      const rule20 = path(ast, 'policy', 'route-map EXPORT', 'rule 20', 'set');
      expect(rule20?.children.map((c) => c.id)).toEqual(['metric 50']);
    });

    it('a brace config made mostly of `set {` blocks is not taken for set format', () => {
      const parser = new SchemaAwareParser({ vendor: getVendor('vyos') });
      parser.parse(['set {', '    a 1', '}', 'set {', '    b 2', '}'].join('\n'));
      expect(parser.getInputFormat()).toBe('brace');
      expect(parser.getWarnings()).toEqual([]);
    });

    it('`set` lines nested inside a brace block are structured, not reported', () => {
      const parser = new SchemaAwareParser({ vendor: getVendor('vyos') });
      const ast = parser.parse(
        ['policy {', '    route-map X {', '        set local-preference 200', '    }', '}'].join('\n')
      );
      expect(parser.getWarnings()).toEqual([]);
      expect(path(ast, 'policy', 'route-map X')?.children.map((c) => c.id)).toEqual([
        'set local-preference 200',
      ]);
    });

    it('top-level set commands in a brace config are still reported', () => {
      const parser = new SchemaAwareParser({ vendor: getVendor('vyos') });
      parser.parse(`${VYOS_ROUTE_MAP}\nset system host-name R1`);
      const warnings = parser.getWarnings();
      expect(warnings.map((w) => w.code)).toEqual(['SET_LINES_IN_BRACE_FORMAT']);
      expect(warnings[0]?.lines).toEqual([15]);
    });

    it('JunOS and PAN-OS brace configs with `then { }` / action blocks raise no warning', () => {
      const junos = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
      junos.parse(
        readFileSync(join(FIXTURES, 'juniper-junos', 'firewall-filter.txt'), 'utf-8')
      );
      expect(junos.getWarnings()).toEqual([]);
      const panos = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
      panos.parse(readFileSync(join(FIXTURES, 'paloalto-panos', 'security-policy.txt'), 'utf-8'));
      expect(panos.getWarnings()).toEqual([]);
    });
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

describe('Set-format delete / deactivate / activate (gecko#64)', () => {
  const junos = (...lines: string[]): { ast: ConfigNode[]; parser: SchemaAwareParser } => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    return { ast: parser.parse(lines.join('\n')), parser };
  };
  const ids = (node: ConfigNode | undefined): string[] | undefined => node?.children.map((c) => c.id);

  it('deactivate drops the statement, like brace `inactive:`', () => {
    const { ast, parser } = junos(
      'set system host-name R1',
      'set system services telnet',
      'set system services ssh',
      'deactivate system services telnet'
    );
    expect(ids(path(ast, 'system', 'services'))).toEqual(['ssh']);
    expect(parser.getWarnings()).toEqual([]);
  });

  it('deactivate drops a whole subtree, including later set lines inside it', () => {
    const { ast } = junos(
      'set system host-name R1',
      'set system syslog file messages any any',
      'deactivate system syslog',
      'set system syslog host 10.0.0.1 any any'
    );
    expect(ids(find(ast, 'system'))).toEqual(['host-name R1']);
  });

  it('activate re-enables a deactivated statement', () => {
    const { ast, parser } = junos(
      'set system services telnet',
      'deactivate system services telnet',
      'activate system services telnet'
    );
    expect(ids(path(ast, 'system', 'services'))).toEqual(['telnet']);
    expect(parser.getWarnings()).toEqual([]);
  });

  it('delete removes a statement or subtree; containers it empties go too', () => {
    const { ast, parser } = junos(
      'set system host-name R1',
      'set system services telnet',
      'set system syslog file messages any any',
      'delete system services telnet',
      'delete system syslog'
    );
    expect(ids(find(ast, 'system'))).toEqual(['host-name R1']);
    expect(parser.getWarnings()).toEqual([]);
  });

  it('applies operations in file order relative to set lines', () => {
    const { ast } = junos(
      'set system services telnet',
      'delete system services telnet',
      'set system services ssh',
      'set system services telnet'
    );
    expect(ids(path(ast, 'system', 'services'))).toEqual(['ssh', 'telnet']);
  });

  it('warns about operations on paths that are not configured', () => {
    const { ast, parser } = junos(
      'deactivate system services telnet',
      'set system services ssh',
      'delete system syslog',
      'activate system services ftp'
    );
    expect(ids(path(ast, 'system', 'services'))).toEqual(['ssh']);
    expect(parser.getWarnings().map((w) => [w.code, w.lines])).toEqual([
      ['SET_FORMAT_UNSTRUCTURED_LINES', [0, 2, 3]],
    ]);
  });

  it('VyOS delete removes the statement', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('vyos') });
    const ast = parser.parse(
      [
        "set system host-name 'r1'",
        "set service ssh port '22'",
        'set service telnet',
        'delete service telnet',
      ].join('\n')
    );
    expect(ids(find(ast, 'service'))).toEqual(['ssh']);
    expect(parser.getWarnings()).toEqual([]);
  });

  it('brace `inactive:` and set `deactivate` produce equivalent ASTs', () => {
    const brace = parse(
      [
        'system {',
        '    host-name R1;',
        '    services {',
        '        inactive: telnet;',
        '        ssh;',
        '    }',
        '    inactive: syslog {',
        '        file messages {',
        '            any any;',
        '        }',
        '    }',
        '}',
        'interfaces {',
        '    inactive: ge-0/0/1 {',
        '        unit 0 {',
        '            family inet {',
        '                address 10.0.1.1/24;',
        '            }',
        '        }',
        '    }',
        '    ge-0/0/0 {',
        '        unit 0 {',
        '            family inet {',
        '                address 10.0.0.1/24;',
        '            }',
        '        }',
        '    }',
        '}',
      ].join('\n'),
      'juniper-junos'
    );
    const set = parse(
      [
        'set system host-name R1',
        'set system services telnet',
        'set system services ssh',
        'set system syslog file messages any any',
        'set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24',
        'set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24',
        'deactivate system services telnet',
        'deactivate system syslog',
        'deactivate interfaces ge-0/0/1',
      ].join('\n'),
      'juniper-junos'
    );
    const comparison = compareAstStructure(brace, set);
    expect(comparison.differences).toEqual([]);
    expect(ids(path(set, 'interfaces'))).toEqual(['ge-0/0/0']);
  });

  it('a deactivated last statement leaves an empty block, as in the brace display', () => {
    const brace = parse('system {\n    services {\n        inactive: telnet;\n    }\n}', 'juniper-junos');
    const set = parse('set system services telnet\ndeactivate system services telnet', 'juniper-junos');
    expect(compareAstStructure(brace, set).differences).toEqual([]);
    expect(path(set, 'system', 'services')?.type).toBe('section');
  });
});

describe('CLI context and prompt lines captured with the configuration (gecko#43)', () => {
  const JUNOS_SET = ['set version 17.4R1.16', 'set system host-name d1', 'set system services ssh'];

  // Junos prints the routing-engine or cluster-node state on the line before
  // the prompt; `show configuration | display set` captured from a switch
  // ends with it.
  const CONTEXT_LINES = [
    '{master:0}',
    '{backup:1}',
    '{linecard:2}',
    '{master}',
    '{backup}',
    '{primary:node0}',
    '{secondary:node1}',
    '{secondary-hold:node1}',
    '{master:member0-re0}',
    '{master:0}[edit]',
    '{primary:node0}[edit interfaces ge-0/0/0]',
    '[edit]',
    '[edit system services]',
  ];

  for (const context of CONTEXT_LINES) {
    it(`Junos set output ending in ${context} parses without warnings`, () => {
      const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
      const ast = parser.parse([...JUNOS_SET, '', context, ''].join('\n'));
      expect(parser.getInputFormat()).toBe('set');
      expect(parser.getWarnings()).toEqual([]);
      expect(ast.map((n) => n.id)).toEqual(['version 17.4R1.16', 'system']);
    });
  }

  it('Junos prompt lines around a set capture are not configuration', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const ast = parser.parse(
      [
        'admin@d1> show configuration | display set | no-more',
        ...JUNOS_SET,
        '',
        '{master:0}',
        'admin@d1>',
        'root@d1:RE:0%',
        'admin@d1#',
      ].join('\n')
    );
    expect(parser.getInputFormat()).toBe('set');
    expect(parser.getWarnings()).toEqual([]);
    expect(ast.map((n) => n.id)).toEqual(['version 17.4R1.16', 'system']);
  });

  it('a Junos context line after a brace configuration is not a block', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const ast = parser.parse(
      ['admin@d1> show configuration', 'system {', '    host-name d1;', '}', '', '{master:0}', 'admin@d1>'].join('\n')
    );
    expect(parser.getInputFormat()).toBe('brace');
    expect(parser.getWarnings()).toEqual([]);
    expect(ast.map((n) => n.id)).toEqual(['system']);
    expect(path(ast, 'system')?.children.map((c) => c.id)).toEqual(['host-name d1']);
  });

  it('brace statements that only look like context lines stay configuration', () => {
    const ast = parse(
      ['interfaces {', '    interface-range R1 {', '        member-range [ ge-0/0/0 ge-0/0/1 ];', '    }', '}'].join('\n'),
      'juniper-junos'
    );
    expect(path(ast, 'interfaces', 'interface-range R1')?.children).toHaveLength(1);
  });

  it('PAN-OS configure-mode context and prompt lines are not configuration', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
    const ast = parser.parse(
      [
        'set deviceconfig system hostname fw1',
        'set deviceconfig system timezone UTC',
        '[edit]',
        'admin@fw1(active-secondary)#',
        'admin@fw1> configure',
        'admin@fw1#',
      ].join('\n')
    );
    expect(parser.getInputFormat()).toBe('set');
    expect(parser.getWarnings()).toEqual([]);
    expect(ast.map((n) => n.id)).toEqual(['deviceconfig']);
  });
});

describe('Set-format values quoted over several lines (gecko#43)', () => {
  // netutils panos_basic_set_sent.txt: PAN-OS shows a multi-line banner verbatim
  const BANNER = [
    '****************************************',
    '*            fw1.example.com           *',
    '*   Unauthorized access is prohibited  *',
    '*   Exit now if you are not authorized *',
    '*                                      *',
    '****************************************"',
  ];
  const PANOS_BANNER = [
    'set mgt-config users admin phash *',
    'set deviceconfig system hostname fw1',
    'set deviceconfig system login-banner "',
    ...BANNER,
    '',
    'set deviceconfig system panorama local-panorama panorama-server 10.0.0.1',
    'set network interface ethernet ethernet1/15 comment "test curly braces {REMOTE DEVICE}"',
  ];

  it('a PAN-OS banner spanning lines is one set command', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
    const ast = parser.parse(PANOS_BANNER.join('\n'));
    expect(parser.getInputFormat()).toBe('set');
    expect(parser.getWarnings()).toEqual([]);

    const system = path(ast, 'deviceconfig', 'system');
    const banner = system?.children.find((c) => c.id.startsWith('login-banner'));
    expect(banner?.id).toBe(`login-banner "\n${BANNER.join('\n')}`);
    expect(banner?.loc.startLine).toBe(2);
    // Lines after the banner keep their own line numbers
    const panorama = system?.children.find((c) => c.id === 'panorama');
    expect(panorama?.loc.startLine).toBe(10);
    expect(ast.map((n) => n.id)).toEqual(['mgt-config', 'deviceconfig', 'network']);
  });

  it('the same banner with CRLF line endings', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
    const ast = parser.parse(PANOS_BANNER.join('\r\n'));
    expect(parser.getWarnings()).toEqual([]);
    const banner = path(ast, 'deviceconfig', 'system')?.children.find((c) => c.id.startsWith('login-banner'));
    expect(banner?.id).toBe(`login-banner "\n${BANNER.join('\n')}`);
  });

  it('a Junos value quoted over several lines is one set command', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const ast = parser.parse(
      ['set system host-name R1', 'set system login message "Authorized', 'use only"', 'set system services ssh'].join('\n')
    );
    expect(parser.getWarnings()).toEqual([]);
    expect(path(ast, 'system', 'login')?.children.map((c) => c.id)).toEqual(['message "Authorized\nuse only"']);
    expect(path(ast, 'system', 'services')?.loc.startLine).toBe(3);
  });

  it('a quote left open by a doubled quote does not swallow the next set commands', () => {
    // Batfish palo_alto quoted-values: `""` at the end of a value
    const parser = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
    const ast = parser.parse(
      [
        'set deviceconfig system hostname quoted-values',
        'set address "addr1" description "quoted description with a ""',
        'set address "addr2" description "quoted description with a " and \'"',
        'set address addr5 description "quoted description"',
      ].join('\n')
    );
    expect(parser.getWarnings()).toEqual([]);
    expect(path(ast, 'address')?.children).toHaveLength(3);
  });

  it('a quote never closed is left as it was', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const ast = parser.parse(
      ['set system host-name R1', 'set system login message "unterminated', 'set system services ssh'].join('\n')
    );
    expect(parser.getWarnings()).toEqual([]);
    expect(path(ast, 'system', 'services')?.children.map((c) => c.id)).toEqual(['ssh']);
  });

  it('a value is not joined past a following set command', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const ast = parser.parse(
      ['set system login message "open', 'set system host-name R1', 'set system services ssh "x"'].join('\n')
    );
    expect(path(ast, 'system')?.children.map((c) => c.id)).toContain('host-name R1');
  });

  it('a value longer than the line limit is not joined', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('paloalto-panos') });
    const long = Array.from({ length: MAX_LINE_LENGTH / 16 + 1 }, () => '*'.repeat(30));
    parser.parse(['set deviceconfig system hostname fw1', 'set deviceconfig system login-banner "', ...long, '*"'].join('\n'));
    expect(parser.getInputFormat()).toBe('brace');
  });

  it('a double quote inside a VyOS single-quoted value does not open a value', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('vyos') });
    const ast = parser.parse(
      [
        "set interfaces ethernet eth0 description 'say \"hi'",
        'set interfaces ethernet eth0 address 10.0.0.1/24',
        'set system host-name "r1"',
      ].join('\n')
    );
    expect(parser.getWarnings()).toEqual([]);
    expect(path(ast, 'interfaces', 'ethernet eth0')?.children).toHaveLength(2);
  });

  it('many unclosed quotes stay linear', () => {
    // Each line opens a value (`\"` is not an escape outside quotes) and none
    // closes one or stops a continuation (upper case), so scanning ahead from
    // every line would be quadratic.
    const lines = Array.from({ length: 20000 }, (_, i) => `SET a${i} b \\"`);
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const start = performance.now();
    parser.parse(lines.join('\n'));
    expect(performance.now() - start).toBeLessThan(2000);
  });
});
