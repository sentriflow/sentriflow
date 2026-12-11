import { resolveJunosGroups } from '../src/engine/junosInheritance';
import { inheritedMasks } from '../src/engine/junosRuleView';
import { SecretIndex } from '../src/engine/secrets/secretIndex';
import { references } from './junos-inheritance-cases/reference';
import { scoped } from './junos-inheritance-cases/scoped';
import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src/engine/document';
import { IncrementalParser } from '../src/parser/IncrementalParser';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import { countBuiltinWork, expectLinearWork } from './helpers/work-counter';
import { getVendor } from '../src/parser/vendors';

const parse = (text: string, startLine = 0) => ConfigDocument.of(new SchemaAwareParser({
  vendor: getVendor('juniper-junos'), startLine,
}).parse(text));

const paths = (doc: ConfigDocument) => doc.statements().filter((n) => !n.children.length)
  .map((n) => [...(doc.ancestors(n) ?? []), n].map((part) => part.id).join(' '));

for (const sample of references) {
  for (const format of ['brace', 'set'] as const) {
    test(sample.title + ' / ' + format, () => {
      const doc = parse(sample[format]);
      const snapshot = JSON.stringify(doc.roots);
      const parents = doc.statements().map((n) => doc.parentOf(n));
      const result = resolveJunosGroups(doc);
      expect(result.unresolved).toEqual([]);
      expect(paths(result.effective)).toEqual(sample.paths);
      expect(JSON.stringify(doc.roots)).toBe(snapshot);
      doc.statements().forEach((n, i) => expect(doc.parentOf(n)).toBe(parents[i]));
      for (const n of result.effective.statements()) {
        expect(doc.parentOf(n)).toBeUndefined();
        expect(result.sources.get(n)?.length).toBeGreaterThan(0);
      }
    });
  }
}

test('only parser-owned root arrays carry Junos provenance, including empty results', () => {
  for (const text of ['', 'set system host-name lab']) {
    const doc = parse(text);
    expect(doc.vendor?.id).toBe('juniper-junos');
    expect(resolveJunosGroups(doc).effective).toBe(doc);
    expect(ConfigDocument.of([...doc.roots]).vendor).toBeUndefined();
  }
  const roots = parse('set groups G system host-name edge\nset apply-groups G').roots;
  const manual = ConfigDocument.of([...roots]);
  expect(resolveJunosGroups(manual).effective).toBe(manual);
});

test('application members keep physical lines, word spans and indexes after set aggregation', () => {
  const doc = parse('set groups A system host-name edge\nset groups B system domain-name lab\nset apply-groups A\nset apply-groups B', 40);
  const result = resolveJunosGroups(doc);
  const physical = doc.topLevel().find((n) => n.id === 'apply-groups [ A B ]');
  expect(physical?.loc.startLine).toBe(43);
  const inherited = result.effective.statements().filter((n) => !n.children.length);
  expect(inherited.map((n) => result.sources.get(n)?.[0]?.applications[0])).toMatchObject([
    { node: physical, memberIndex: 0, line: 42, start: 17, end: 18 },
    { node: physical, memberIndex: 1, line: 43, start: 17, end: 18 },
  ]);
  expect(inherited.map((n) => n.loc.startLine)).toEqual([40, 41]);
});

test('repeated set exclusions are children with individual locations', () => {
  const doc = parse('set system apply-groups-except A\nset system apply-groups-except B');
  expect(doc.statements().find((n) => n.id === 'apply-groups-except')?.children.map((n) => [n.id, n.loc.startLine]))
    .toEqual([['A', 0], ['B', 1]]);
});

test('repeated authentication members and scalar source spans refer to the physical lines', () => {
  const lines = [
    'set groups G system authentication-order radius',
    'set groups G system authentication-order password',
    'set groups G system host-name edge',
    'set apply-groups G',
  ];
  const result = resolveJunosGroups(parse(lines.join('\n')));
  const leaves = result.effective.statements().filter((n) => !n.children.length);
  const spans = leaves.flatMap((node) => result.sources.get(node) ?? []);
  expect(spans.map((s) => [s.line, s.memberIndex, lines[s.line]?.slice(s.start, s.end)])).toEqual([
    [0, 0, 'radius'], [1, 1, 'password'], [2, 0, 'host-name edge'],
  ]);
});

test('a mixed set group list keeps bracket member positions and snippet offsets', () => {
  const lines = ['set groups G system host-name a', 'set groups H snmp contact b', 'set groups I system domain-name c',
    'set apply-groups [ G H ]', 'set apply-groups I'];
  const result = resolveJunosGroups(parse(lines.join('\n'), 10));
  const origins = result.effective.statements().filter((n) => !n.children.length)
    .map((n) => result.sources.get(n)?.[0]?.applications[0]);
  expect(origins.map((s) => s && [s.line, s.memberIndex, lines[s.line - 10]?.slice(s.start, s.end)]))
    .toEqual([[13, 0, 'G'], [14, 2, 'I'], [13, 1, 'H']]);
});

test('a manual or non-Junos document does not acquire Junos semantics', () => {
  const input = new SchemaAwareParser({ vendor: getVendor('cisco-ios') }).parse('apply-groups G\n');
  const doc = ConfigDocument.from({ roots: input, vendor: getVendor('cisco-ios') });
  expect(resolveJunosGroups(doc).effective).toBe(doc);
});

test('source nodes and copies do not share mutable arrays or locations', () => {
  const doc = parse('set groups G system host-name a\nset apply-groups G');
  const first = resolveJunosGroups(doc);
  const second = resolveJunosGroups(doc);
  for (const n of first.effective.statements()) {
    const source = first.sources.get(n)?.[0]?.node;
    expect(n.children).not.toBe(source?.children);
    expect(n.words).not.toBe(source?.words);
    expect(n.loc).not.toBe(source?.loc);
    expect(second.effective.statements()).not.toContain(n);
  }
});

for (const sample of scoped) {
  for (const format of ['brace', 'set'] as const) {
    test(sample.title + ' / ' + format, () => {
      const result = resolveJunosGroups(parse(sample[format]));
      expect(result.unresolved).toEqual([]);
      const actual = paths(result.effective);
      for (const expected of sample.expected) expect(actual).toContain(expected);
      expect(actual.join(' ')).not.toContain('<');
      for (const absent of sample.absent ?? []) expect(actual).not.toContain(absent);
    });
  }
}

for (const [reason, brace, set] of [
  ['conditional', 'groups { G { when { model mx240; } system { host-name hidden; } } } apply-groups G;',
    'set groups G when model mx240\nset groups G system host-name hidden\nset apply-groups G'],
  ['conditional', 'groups { re0 { system { host-name hidden; } } } apply-groups re0;',
    'set groups re0 system host-name hidden\nset apply-groups re0'],
  ['logical-system', 'groups { G { system { host-name hidden; } } } logical-systems { red { apply-groups G; } }',
    'set groups G system host-name hidden\nset logical-systems red apply-groups G'],
  ['missing-group', 'groups { inactive: G { system { host-name hidden; } } } apply-groups G;',
    'set groups G system host-name hidden\ndeactivate groups G\nset apply-groups G'],
  ['cycle', 'groups { G { apply-groups H; } H { apply-groups G; } } apply-groups G;',
    'set groups G apply-groups H\nset groups H apply-groups G\nset apply-groups G'],
] as const) {
  test('§5, §19–21 and deactivate: explicit unresolved ' + reason + ' / ' + set.split('\n')[0], () => {
    for (const input of [brace, set]) {
      const result = resolveJunosGroups(parse(input));
      expect(result.unresolved.map((u) => u.reason)).toContain(reason);
      expect(JSON.stringify(result.unresolved)).not.toContain('hidden');
      expect(paths(result.effective)).not.toContain('system host-name hidden');
    }
  });
}

test('§18 display inheritance defaults is a separate operation', () => {
  for (const text of ['system { ports { console { log-out-on-disconnect; } } }', 'set system ports console log-out-on-disconnect']) {
    const doc = parse(text);
    expect(resolveJunosGroups(doc).effective).toBe(doc);
    expect(paths(doc)).not.toContain('system ports console type vt100');
  }
});

test('local name-server options survive unrelated inheritance', () => {
  const result = resolveJunosGroups(parse('groups { G { system { host-name edge; } } } apply-groups G; system { name-server { 192.0.2.7 { routing-instance mgmt; } } }'));
  expect(paths(result.effective)).toContain('system name-server 192.0.2.7 routing-instance mgmt');
});

test('an unsupported inherited name-server option is reported, never silently discarded', () => {
  const result = resolveJunosGroups(parse('groups { G { system { name-server { 192.0.2.7 { routing-instance mgmt; } } } } } apply-groups G;'));
  expect(result.unresolved.map((u) => u.reason)).toContain('unsupported-path');
});

test('deactivated applications never introduce active settings', () => {
  for (const text of [
    'groups { G { system { host-name off; } } } inactive: apply-groups G;',
    'set groups G system host-name off\nset apply-groups G\ndeactivate apply-groups G',
  ]) {
    const result = resolveJunosGroups(parse(text));
    expect(paths(result.effective)).not.toContain('system host-name off');
  }
});

test('incremental brace edits keep the vendor and group application on the returned roots', () => {
  const parser = new IncrementalParser({ vendor: getVendor('juniper-junos') });
  const original = [
    'groups {', '  G {', '    system {', '      host-name lab;', '    }', '  }', '}',
    'apply-groups G;', 'system {', '  domain-name old;', '}', 'snmp {', '  contact ops;', '}',
  ].join('\n');
  parser.parse('junos', original, 1);
  const doc = ConfigDocument.of(parser.parse('junos', original.replace('old', 'new'), 2));
  expect(parser.getLastStats()?.fullParse).toBe(false);
  expect(paths(resolveJunosGroups(doc).effective)).toEqual(['system domain-name new', 'system host-name lab', 'snmp contact ops']);
});

for (const [title, given, expected] of [
  ['quoted and repeated', ['set apply-groups [ "one two" B ]', 'set apply-groups C'], [[3, '"one two"'], [3, 'B'], [4, 'C']]],
  ['keyword as name', ['set apply-groups apply-groups', 'set apply-groups B', 'set apply-groups C'], [[3, 'apply-groups'], [4, 'B'], [5, 'C']]],
  ['brackets touching names', ['set apply-groups [A B]', 'set apply-groups C'], [[3, 'A'], [3, 'B'], [4, 'C']]],
] as const) {
  test('set application origins with ' + title, () => {
    const lines = [
      'set groups ' + expected[0][1] + ' system host-name edge',
      'set groups B system domain-name lab', 'set groups C snmp contact ops', ...given,
    ];
    const result = resolveJunosGroups(parse(lines.join('\n'), 17));
    expect(result.unresolved).toEqual([]);
    expect(paths(result.effective)).toEqual(['system host-name edge', 'system domain-name lab', 'snmp contact ops']);
    expect(result.effective.statements().filter((n) => !n.children.length).map((n) => {
      const application = result.sources.get(n)?.[0]?.applications[0];
      return application && [application.line - 17, lines[application.line - 17]?.slice(application.start, application.end)];
    })).toEqual(expected.map((pair) => [...pair]));
  });
}

test('compact brace application lists retain the names and individual word spans', () => {
  const line = 'groups { A { system { host-name a; } } B { system { domain-name b; } } } apply-groups [A B];';
  const result = resolveJunosGroups(parse(line));
  expect(result.unresolved).toEqual([]);
  expect(paths(result.effective)).toEqual(['system host-name a', 'system domain-name b']);
  expect(result.effective.statements().filter((n) => !n.children.length).map((n) => {
    const app = result.sources.get(n)?.[0]?.applications[0];
    return app && line.slice(app.start, app.end);
  })).toEqual(['A', 'B']);
});

for (const suffix of ['root-authentication encrypted-password EXAMPLE', 'authentication-order password']) {
  test('deactivating the final set value leaves no effective ' + suffix, () => {
    const path = 'groups G system ' + suffix;
    const result = resolveJunosGroups(parse('set ' + path + '\ndeactivate ' + path + '\nset apply-groups G'));
    expect(result.effective.statements().map((n) => n.id)).toEqual(
      suffix.startsWith('root-') ? ['system', 'root-authentication'] : ['system']
    );
    for (const n of result.effective.statements()) expect(result.sources.get(n)?.length).toBeGreaterThan(0);
  });
}

test('a deactivated local value cannot block the inherited singleton', () => {
  const input = 'set groups G system login message visible\nset apply-groups G\nset system login message hidden\ndeactivate system login message hidden';
  expect(paths(resolveJunosGroups(parse(input)).effective)).toEqual(['system login message visible']);
});

test('deactivating one member of a bracketed group list keeps only active applications with correct origins', () => {
  const lines = ['set groups G system host-name off', 'set groups H system domain-name lab', 'set apply-groups [ G H ]',
    'deactivate apply-groups G'];
  const result = resolveJunosGroups(parse(lines.join('\n')));
  expect(paths(result.effective)).toEqual(['system domain-name lab']);
  const leaf = result.effective.statements().find((n) => n.id === 'domain-name lab');
  const app = leaf && result.sources.get(leaf)?.[0]?.applications[0];
  expect(app && [app.line, lines[app.line]?.slice(app.start, app.end)]).toEqual([2, 'H']);
});

// §11 verifies distinct name-server and SNMP members only. Other combinations
// need their own evidence before the inherited members can affect the result.
for (const [title, input, expected] of [
  ['authentication order', 'set groups G system authentication-order radius\nset apply-groups G\nset system authentication-order password', 'system authentication-order password'],
  ['duplicate authentication method', 'set groups G system authentication-order radius\nset apply-groups G\nset system authentication-order radius', 'system authentication-order radius'],
  ['duplicate SNMP interface', 'set groups G snmp interface ge-0/0/1.0\nset apply-groups G\nset snmp interface ge-0/0/1.0', 'snmp interface ge-0/0/1.0'],
  ['duplicate server', 'set groups G system name-server 192.0.2.1\nset apply-groups G\nset system name-server 192.0.2.1 routing-instance mgmt', 'system name-server 192.0.2.1 routing-instance mgmt'],
] as const) {
  test('unverified ' + title + ' merge preserves local configuration and reports the application', () => {
    const result = resolveJunosGroups(parse(input));
    expect(paths(result.effective)).toEqual([expected]);
    expect(result.unresolved).toContainEqual({ line: 1, reason: 'unsupported-path' });
  });
}

for (const [title, input] of [
  ['brace', 'groups { G { system { name-server { 192.0.2.1; } } } } system { name-server { apply-groups G; } }'],
  ['set', 'set groups G system name-server 192.0.2.1\nset system name-server apply-groups G'],
] as const) {
  test('name-server scope resolves an application in ' + title, () => {
    const result = resolveJunosGroups(parse(input));
    expect(result.unresolved).toEqual([]);
    expect(paths(result.effective)).toEqual(['system name-server 192.0.2.1']);
  });
}

test('name-server exclusion cannot promote the excluded member or render a directive as an address', () => {
  const result = resolveJunosGroups(parse('set groups G system name-server 192.0.2.1\nset apply-groups G\nset system name-server apply-groups-except G'));
  expect(result.unresolved).toEqual([]);
  expect(paths(result.effective)).toEqual(['system name-server']);
});

for (const setting of ['system name-server <*>', 'snmp interface <*>']) {
  test('wildcards cannot create a literal list member in ' + setting, () => {
    const result = resolveJunosGroups(parse('set groups G ' + setting + '\nset apply-groups G'));
    expect(result.unresolved).toContainEqual({ line: 1, reason: 'wildcard' });
    expect(paths(result.effective).join(' ')).not.toContain('<*>');
  });
}

test('nested applications project the target path and retain both origins', () => {
  const result = resolveJunosGroups(parse('set groups G apply-groups H\nset groups H system host-name yes\nset system apply-groups G'));
  expect(result.unresolved).toEqual([]);
  expect(paths(result.effective)).toEqual(['system host-name yes']);
  const leaf = result.effective.statements().at(-1)!;
  expect(result.sources.get(leaf)?.[0]?.applications.map((a) => a.line)).toEqual([2, 0]);
});

for (const server of ['radius-server', 'tacplus-server']) {
  test('inline ' + server + ' secrets on a single address respect local priority', () => {
    const input = 'groups { G { system { ' + server + ' { 192.0.2.2 secret inherited; } } } } apply-groups G; ' +
      'system { ' + server + ' { 192.0.2.2 secret local; } }';
    const result = resolveJunosGroups(parse(input));
    expect(paths(result.effective)).toEqual(['system ' + server + ' 192.0.2.2 secret local']);
    expect(result.unresolved).toEqual([]);
  });
}

for (const [local, inherited, expected] of [
  ['192.0.2.2 secret local;', '192.0.2.2 { secret inherited; }', ['secret local']],
  ['192.0.2.2 { port 1812; }', '192.0.2.2 secret inherited;', ['port 1812', 'secret inherited']],
] as const) {
  test('block and inline AAA fields share one address with ' + local, () => {
    const text = 'groups { G { system { radius-server { ' + inherited + ' } } } } apply-groups G; ' +
      'system { radius-server { ' + local + ' } }';
    const result = resolveJunosGroups(parse(text));
    expect(paths(result.effective)).toEqual(expected.map((field) => 'system radius-server 192.0.2.2 ' + field));
    const secret = result.effective.statements().find((n) => n.id.startsWith('secret '));
    const record = secret && result.sources.get(secret)?.[0];
    expect(record && text.slice(record.start, record.end)).toBe(expected.at(-1));
    expect(result.unresolved).toEqual([]);
  });
}

for (const server of ['radius-server', 'name-server']) {
  test('unsupported inline ' + server + ' options stay unresolved', () => {
    const text = 'groups { G { system { ' + server + ' { 192.0.2.2 routing-instance mgmt; } } } } apply-groups G;';
    const result = resolveJunosGroups(parse(text));
    expect(result.unresolved).toContainEqual({ line: 0, reason: 'unsupported-path' });
  });
}

test('unmatched operations never repeatedly expand the same set list', () => {
  expectLinearWork((size) => {
    const names = Array.from({ length: size }, (_, i) => 'G' + String(i).padStart(3, '0'));
    const text = ['set apply-groups [ ' + names.join(' ') + ' ]',
      ...names.map((name) => 'deactivate apply-groups missing-' + name)].join('\n');
    return countBuiltinWork(() => parse(text)).work;
  }, 32);
});

test('individual deactivation in a set SNMP interface list preserves surviving members and their original spans', () => {
  const line = 'set groups G snmp interface [ ge-0/0/0.0 ge-0/0/1.0 ge-0/0/2.0 ]';
  const result = resolveJunosGroups(parse(line + '\ndeactivate groups G snmp interface ge-0/0/0.0\nset apply-groups G'));
  expect(paths(result.effective)).toEqual(['snmp interface [ ge-0/0/1.0 ge-0/0/2.0 ]']);
  const list = result.effective.statements().find((n) => n.id.startsWith('interface '));
  expect(list && result.sources.get(list)?.map((m) => line.slice(m.start, m.end))).toEqual(['ge-0/0/1.0', 'ge-0/0/2.0']);
});

for (const [name, app, operation] of [
  ['G', '"G"', 'deactivate apply-groups G'],
  ['G', 'G', 'deactivate apply-groups "G"'],
  ['"G"', 'G', 'deactivate groups G'],
  ['G', 'G', 'delete groups "G"'],
] as const) {
  test('group identities ignore optional quotes in ' + operation, () => {
    const text = 'set groups ' + name + ' system host-name edge\nset apply-groups ' + app + '\n' + operation;
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const result = resolveJunosGroups(ConfigDocument.of(parser.parse(text)));
    expect(paths(result.effective)).not.toContain('system host-name edge');
    expect(parser.getWarnings()).toEqual([]);
  });
}

test('an explicit address on the name-server header keeps its own options under unrelated inheritance', () => {
  const text = 'groups { G { system { host-name edge; } } } apply-groups G; ' +
    'system { name-server 192.0.2.1 { routing-instance mgmt; } }';
  const result = resolveJunosGroups(parse(text));
  expect(paths(result.effective)).toEqual(['system name-server 192.0.2.1 routing-instance mgmt', 'system host-name edge']);
  expect(result.unresolved).toEqual([]);
  const address = result.effective.statements().find((n) => n.id === '192.0.2.1');
  const record = address && result.sources.get(address)?.[0];
  expect(record && text.slice(record.start, record.end)).toBe('192.0.2.1');
});

for (const server of ['radius-server', 'tacplus-server']) {
  test('a ' + server + ' address on the header overrides the same inherited address in a block', () => {
    const text = 'groups { G { system { ' + server + ' { 192.0.2.1 { secret inherited; } } } } } apply-groups G; ' +
      'system { ' + server + ' 192.0.2.1 { secret local; } }';
    const result = resolveJunosGroups(parse(text));
    expect(paths(result.effective)).toEqual(['system ' + server + ' 192.0.2.1 secret local']);
    expect(result.unresolved).toEqual([]);
  });
}

for (const [setting, removed, kept] of [
  ['snmp interface', 'ge-0/0/0.0', 'ge-0/0/1.0'],
  ['system authentication-order', 'radius', 'password'],
] as const) {
  for (const [configured, operand] of [[removed, '"' + removed + '"'], ['"' + removed + '"', removed]]) {
    test('deactivate ' + setting + ' member ' + operand + ' despite different quoting', () => {
      const path = 'groups G ' + setting;
      const line = 'set ' + path + ' [ ' + configured + ' ' + kept + ' ]';
      const text = line + '\ndeactivate ' + path + ' ' + operand + '\nset apply-groups G';
      const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
      const result = resolveJunosGroups(ConfigDocument.of(parser.parse(text)));
      expect(parser.getWarnings()).toEqual([]);
      expect(paths(result.effective)).toEqual([setting + ' ' + kept]);
      const leaf = result.effective.statements().find((n) => !n.children.length);
      const source = leaf && result.sources.get(leaf)?.[0];
      expect(source && line.slice(source.start, source.end)).toBe(kept);
    });
  }
}

for (const [configured, operation, surviving] of [
  ['G', 'deactivate system apply-groups-except "G"', 'H'],
  ['"G"', 'deactivate system apply-groups-except G', 'H'],
  ['G', 'delete system apply-groups-except G', 'H'],
  ['G', 'deactivate system apply-groups-except G\nactivate system apply-groups-except "G"\ndelete system apply-groups-except H', 'G'],
] as const) {
  test('bracketed exclusion members support ' + operation, () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    const input = 'set system apply-groups-except [ ' + configured + ' H ]\n' + operation;
    const doc = ConfigDocument.of(parser.parse(input));
    expect(parser.getWarnings()).toEqual([]);
    expect(paths(doc)).toEqual(['system apply-groups-except ' + surviving]);
  });
}

for (const [groupSetting, unresolved] of [
  ['host-name edge;', false],
  ['name-server 192.0.2.1;', true],
] as const) {
  test('repeated local name-server retains routing options when the group sets ' + groupSetting, () => {
    const text = 'groups { G { system { ' + groupSetting + ' } } } apply-groups G; system { ' +
      'name-server 192.0.2.1; name-server { 192.0.2.1 { routing-instance mgmt_junos; } } }';
    const result = resolveJunosGroups(parse(text));
    expect(paths(result.effective)).toContain('system name-server 192.0.2.1 routing-instance mgmt_junos');
    expect(result.unresolved).toEqual(unresolved ? [{ line: 0, reason: 'unsupported-path' }] : []);
    const option = result.effective.statements().find((n) => n.id === 'routing-instance mgmt_junos');
    const source = option && result.sources.get(option)?.[0];
    expect(source && text.slice(source.start, source.end)).toBe('routing-instance mgmt_junos');
    expect(source?.applications).toEqual([]);
  });
}

test('an ambiguous quoted set-list name reports its physical line and never selects the collapsed spelling', () => {
  const input = [
    'set groups "one  two" system host-name intended', 'set groups "one two" system host-name wrong',
    'set groups H snmp contact ops', 'set apply-groups [ "one  two" H ]', 'set apply-groups I',
    'set system domain-name explicit',
  ];
  const result = resolveJunosGroups(parse(input.join('\n'), 30));
  expect(result.unresolved).toContainEqual({ line: 33, reason: 'unsupported-path' });
  expect(paths(result.effective)).not.toContain('system host-name wrong');
  expect(paths(result.effective)).toContain('system domain-name explicit');
});

// §7 of the Juniper configuration groups guide, extended to multiple exclusions.
test('exceptions at two depths drop only the named contributions and stay inside their subtree', () => {
  for (const input of [
    'groups { A { system { host-name a; } snmp { contact keep; } } B { system { domain-name b; } } C { system { login { message hide; } services { ssh; } } } } apply-groups [ A B C ]; system { apply-groups-except [ A B ]; login { apply-groups-except C; announcement local; } }',
    ['groups A system host-name a', 'groups A snmp contact keep', 'groups B system domain-name b',
      'groups C system login message hide', 'groups C system services ssh', 'apply-groups [ A B C ]',
      'system apply-groups-except A', 'system apply-groups-except B', 'system login apply-groups-except C',
      'system login announcement local'].map((s) => 'set ' + s).join('\n'),
  ]) {
    const result = resolveJunosGroups(parse(input));
    expect(result.unresolved).toEqual([]);
    expect(paths(result.effective).sort()).toEqual(['snmp contact keep', 'system login announcement local', 'system services ssh']);
  }
});

test('root exclusions remain unresolved, preserving local values', () => {
  const r = resolveJunosGroups(parse('set groups A system domain-name hidden\nset apply-groups A\nset apply-groups-except A\nset system host-name local'));
  expect(r.unresolved).toEqual([{ line: 2, reason: 'exclusion' }]);
  expect(paths(r.effective)).toEqual(['system host-name local']);
});

test('§9 wildcard classes, complements and literal characters match existing names only', () => {
  for (const [pattern, yes, no] of [
    ['ge-?/0/[1-3]', 'ge-0/0/1', 'ge-0/0/4'], ['x[!ab]', 'xc', 'xa'], ['x[*]', 'x*', 'xb'],
    ['x[?]', 'x?', 'xa'], ['x[', 'x[', 'xy'], ['x[]a]', 'x]', 'xb'], ['x.+', 'x.+', 'xxx'],
  ] as const) {
    for (const input of [
      'groups { G { interfaces { <' + pattern + '> { description ok; } } } } apply-groups G; interfaces { ' + yes + ' { disable; } ' + no + ' { disable; } }',
      'set groups G interfaces <' + pattern + '> description ok\nset apply-groups G\nset interfaces ' + yes + ' disable\nset interfaces ' + no + ' disable',
    ]) {
      const result = resolveJunosGroups(parse(input));
      expect(result.unresolved).toEqual([]);
      expect(paths(result.effective).filter((s) => s.endsWith('description ok'))).toEqual(['interfaces ' + yes + ' description ok']);
    }
  }
});

test('wildcard-only declarations do not create objects or target inactive ones', () => {
  const r = resolveJunosGroups(parse('set groups G interfaces <*> description hidden\nset apply-groups G\nset interfaces xe-0/0/1 disable\ndeactivate interfaces xe-0/0/1'));
  expect(r.unresolved).toEqual([]);
  expect(paths(r.effective).join(' ')).not.toContain('hidden');
  expect(paths(r.effective).join(' ')).not.toContain('<');
});

test('undocumented backslash escapes do not guess a wildcard result', () => {
  const r = resolveJunosGroups(parse('set groups G interfaces <x\\*> description hidden\nset interfaces x1 disable\nset apply-groups G'));
  expect(r.unresolved).toContainEqual({ line: 2, reason: 'wildcard' });
  expect(paths(r.effective)).toEqual(['interfaces x1 disable']);
});

test('§21 conjunctive conditions and device-specific groups cannot be inferred from text', () => {
  for (const input of [
    'groups { G { when { model mx240; member 2; } system { host-name private; } } } apply-groups G;',
    'set groups G when model mx240\nset groups G when member 2\nset groups G system host-name private\nset apply-groups G',
  ]) {
    const r = resolveJunosGroups(parse(input));
    expect(r.unresolved.map((u) => u.reason)).toEqual(['conditional']);
    expect(paths(r.effective)).toEqual([]);
    expect(JSON.stringify(r.unresolved)).not.toContain('private');
  }
});

// Group-in-group projection and resource limits are software safety cases.
test('nested scoped application uses a full path and respects sibling exceptions', () => {
  for (const input of [
    'groups { A { interfaces { <*> { apply-groups B; } } } B { interfaces { <*> { description keep; } } } } apply-groups A; interfaces { x { apply-groups-except B; disable; } y { disable; } }',
    'set groups A interfaces <*> apply-groups B\nset groups B interfaces <*> description keep\nset apply-groups A\nset interfaces x apply-groups-except B\nset interfaces x disable\nset interfaces y disable',
  ]) {
    const r = resolveJunosGroups(parse(input));
    expect(r.unresolved).toEqual([]);
    expect(paths(r.effective).sort()).toEqual(['interfaces x disable', 'interfaces y description keep', 'interfaces y disable']);
  }
});

test('nested missing and cyclic references report the physical application without disclosing names', () => {
  const r = resolveJunosGroups(parse('set groups A apply-groups [ SECRET A ]\nset apply-groups A\nset system host-name local', 12));
  expect(r.unresolved).toEqual([{ line: 12, reason: 'missing-group' }, { line: 12, reason: 'cycle' }]);
  expect(paths(r.effective)).toEqual(['system host-name local']);
});

test('ordinary inputs above the measured 801 statements and four applications remain supported', () => {
  const names = Array.from({ length: 900 }, (_, i) => 'set interfaces xe-' + i + ' disable');
  const r = resolveJunosGroups(parse(['set groups A interfaces <*> description ok', 'set apply-groups A', ...names].join('\n')));
  expect(r.unresolved).toEqual([]);
  expect(paths(r.effective).filter((s) => s.endsWith('description ok'))).toHaveLength(900);
});

for (const [reason, input] of [
  ['depth-limit', Array.from({ length: 80 }, (_, i) => 'set groups G' + i + ' apply-groups G' + (i + 1)).join('\n') + '\nset apply-groups G0'],
  ['work-limit', 'set groups G interfaces <' + '*a'.repeat(2000) + 'z> description hidden\nset apply-groups G\nset interfaces ' + 'a'.repeat(2000) + ' disable'],
  ['work-limit', Array.from({ length: 23 }, (_, i) => 'set groups G' + i + ' apply-groups [ G' + (i + 1) + ' G' + (i + 1) + ' ]').join('\n') + '\nset groups G23 system domain-name hidden\nset apply-groups G0'],
  ['output-limit', [...Array.from({ length: 160 }, (_, i) => 'set groups G interfaces <*> unit ' + i + ' family iso'),
    ...Array.from({ length: 100 }, (_, i) => 'set interfaces x' + i + ' disable'), 'set apply-groups G'].join('\n')],
] as const) {
  test('bounded expansion preserves explicit statements on ' + reason + ' / ' + input.length, () => {
    const r = resolveJunosGroups(parse(input + '\nset system host-name local'));
    expect(r.unresolved.map((u) => u.reason)).toContain(reason);
    expect(paths(r.effective)).toContain('system host-name local');
    expect(paths(r.effective).join(' ')).not.toContain('hidden');
    expect(JSON.stringify(r.unresolved)).not.toContain('hidden');
  });
}

test('an unmatched template or unsupported leaf never creates a phantom inherited setting', () => {
  for (const input of [
    'set groups G interfaces <*> description unused\nset apply-groups G',
    'set groups G protocols bgp group edge metric-out igp\nset apply-groups G',
    'set groups G interfaces irb unit 0 family inet address <*> vrrp-group <*> track interface ae0.0 priority-cost 10\nset apply-groups G',
  ]) {
    const r = resolveJunosGroups(parse(input));
    expect(paths(r.effective)).toEqual([]);
    if (!input.includes('unused')) expect(r.unresolved.map((u) => u.reason)).toContain('unsupported-path');
  }
});

test('a scoped nested application contributes fallback fields after direct group settings', () => {
  for (const input of [
    'groups { G { system { apply-groups H; host-name preferred; } } H { system { host-name other; domain-name example.org; } } } apply-groups G;',
    'set groups G system apply-groups H\nset groups G system host-name preferred\nset groups H system host-name other\nset groups H system domain-name example.org\nset apply-groups G',
  ]) {
    const r = resolveJunosGroups(parse(input));
    expect(paths(r.effective).sort()).toEqual(['system domain-name example.org', 'system host-name preferred']);
    expect(r.unresolved).toEqual([]);
  }
});

test('§9 independent physical and logical MTU fields inherit through a quoted interface wildcard', () => {
  const r = resolveJunosGroups(parse('set groups G interfaces "<[xe][et]-*>" mtu 9300\nset groups G interfaces "<[xe][et]-*>" unit <*> family inet mtu 9000\nset interfaces xe-0/0/0:0 apply-groups G\nset interfaces xe-0/0/0:0 unit 0 family inet address 192.0.2.1/31'));
  expect(paths(r.effective)).toContain('interfaces xe-0/0/0:0 mtu 9300');
  expect(paths(r.effective)).toContain('interfaces xe-0/0/0:0 unit 0 family inet mtu 9000');
  expect(r.unresolved).toEqual([]);
});

test('a device-dependent group recommends a resolved export without disclosing its name', () => {
  const r = resolveJunosGroups(parse('set groups SECRET when member 1\nset groups SECRET system host-name confidential\nset apply-groups SECRET'));
  expect(r.advice).toContain('display inheritance');
  expect(r.advice).not.toContain('SECRET');
});

test('an earlier wildcard supplies a field for a literal created later in the same group', () => {
  const r = resolveJunosGroups(parse('set groups G interfaces <*> description chosen\nset groups G interfaces xe-1 description later\nset groups G interfaces xe-1 mtu 9000\nset apply-groups G'));
  expect(r.unresolved).toEqual([]);
  expect(paths(r.effective)).toEqual(['interfaces xe-1 description chosen', 'interfaces xe-1 mtu 9000']);
});

test('a parent exception also blocks a nested reference encountered below the parent', () => {
  const input = [
    'set groups A system login apply-groups B', 'set groups A system login announcement ok',
    'set groups B system login message excluded', 'set groups B snmp contact sibling',
    'set system apply-groups-except B', 'set apply-groups [ A B ]',
  ];
  const r = resolveJunosGroups(parse(input.join('\n')));
  expect(paths(r.effective).sort()).toEqual(['snmp contact sibling', 'system login announcement ok']);
  expect(r.unresolved).toEqual([]);
});

test('disjoint applications have independent cycle stacks, source chains and copies', () => {
  const input = [
    'set groups A apply-groups B', 'set groups B interfaces <*> description inherited',
    'set interfaces a apply-groups A', 'set interfaces b apply-groups A',
  ];
  const r = resolveJunosGroups(parse(input.join('\n')));
  const leaves = r.effective.statements().filter((n) => n.id === 'description inherited');
  expect(r.unresolved).toEqual([]);
  expect(leaves.map((n) => r.sources.get(n)?.[0]?.applications.map((a) => a.line))).toEqual([[2, 0], [3, 0]]);
  expect(leaves[0]?.words).not.toBe(leaves[1]?.words);
});

test('a large number of nonmatching templates is work even with no inherited output', () => {
  const lines = [
    ...Array.from({ length: 420 }, (_, i) => 'set groups G interfaces <unused-' + i + '*> description hidden'),
    ...Array.from({ length: 420 }, (_, i) => 'set interfaces xe-' + i + ' disable'), 'set apply-groups G',
  ];
  const r = resolveJunosGroups(parse(lines.join('\n')));
  expect(r.unresolved).toEqual([{ line: 840, reason: 'work-limit' }]);
  expect(paths(r.effective)).toHaveLength(420);
});

for (const server of ['radius-server', 'tacplus-server']) {
  for (const [form, input] of [
    ['set', 'set groups G system SERVER <*> secret inherited\nset system SERVER 192.0.2.1 apply-groups G'],
    ['brace', 'groups { G { system { SERVER { <*> { secret inherited; } } } } } system { SERVER { 192.0.2.1 { apply-groups G; } } }'],
    ['inline', 'groups { G { system { SERVER { <*> secret inherited; } } } } system { SERVER { 192.0.2.1 { apply-groups G; } } }'],
  ] as const) {
    test('server wildcards stay unresolved at an individual ' + server + ' address / ' + form, () => {
      const r = resolveJunosGroups(parse(input.replaceAll('SERVER', server)));
      expect(r.unresolved).toEqual([{ line: form === 'set' ? 1 : 0, reason: 'wildcard' }]);
      expect(paths(r.effective)).toEqual(['system ' + server + ' 192.0.2.1']);
    });
  }
}

for (const [scope, target] of [['root', ''], ['target', 'system '], ['ancestor', 'system login ']] as const) {
  test('unsupported group exclusion withholds the affected contribution only / ' + scope, () => {
    const apply = 'apply-groups [ A C ]';
    const local = 'announcement local;';
    const login = 'login { ' + (scope === 'ancestor' ? apply + '; ' : '') + local + ' }';
    const brace = 'groups { A { system { apply-groups B; apply-groups-except B; } } B { system { login { message hidden; } } } C { system { services { ssh; } } } } ' +
      (scope === 'root' ? apply + '; ' : '') + 'system { ' + (scope === 'target' ? apply + '; ' : '') + login + ' }';
    const set = ['set groups A system apply-groups B', 'set groups A system apply-groups-except B',
      'set groups B system login message hidden', 'set groups C system services ssh',
      'set ' + target + apply, 'set system login announcement local'].join('\n');
    for (const input of [set, brace]) {
      const r = resolveJunosGroups(parse(input));
      expect(r.unresolved).toEqual([{ line: input === set ? 1 : 0, reason: 'exclusion' }]);
      expect(paths(r.effective).sort()).toEqual(scope === 'ancestor'
        ? ['system login announcement local'] : ['system login announcement local', 'system services ssh']);
    }
  });
}

test('a scoped wildcard cannot stand for a structural keyword or an unknown key', () => {
  for (const input of [
    'set groups G <*> services ssh root-login deny\nset system apply-groups G',
    'groups { G { system { <*> { ssh { root-login deny; } } } } } system { services { apply-groups G; } }',
    'set groups G interfaces <*> <*> 0 family inet mtu 9999\nset interfaces xe0 unit 0 apply-groups G',
    'groups { G { protocols { bgp { <*> edge { preference 200; } } } } } protocols { bgp { group edge { apply-groups G; } } }',
  ]) {
    const r = resolveJunosGroups(parse(input));
    expect(r.unresolved.map((u) => u.reason)).toContain('wildcard');
    expect(paths(r.effective).join(' ')).not.toMatch(/root-login deny|mtu 9999|preference 200/);
  }
});

for (const [parent, child, a, b] of [
  ['interfaces', 'xe-1', 'description hidden', 'mtu 9876'],
  ['system radius-server', '192.0.2.1', 'secret hidden', 'secret other'],
] as const) {
  test('bracketed application and exclusion child members under ' + parent, () => {
    const groups = ['set groups G ' + parent + ' ' + child + ' ' + a, 'set groups H ' + parent + ' ' + child + ' ' + b];
    const local = 'set ' + parent + ' ' + child + ' ' + (parent === 'interfaces' ? 'disable' : 'port 1812');
    for (const values of ['[ G H ]', '[G H]']) {
      const application = 'set ' + parent + ' apply-groups ' + values;
      const r = resolveJunosGroups(parse([...groups, application, local].join('\n')));
      expect(r.unresolved).toEqual([]);
      const match = r.effective.statements().find((node) => node.id === a);
      const origin = match && r.sources.get(match)?.[0]?.applications[0];
      expect(origin && [origin.line, origin.memberIndex, application.slice(origin.start, origin.end)]).toEqual([2, 0, 'G']);
      if (parent === 'interfaces') {
        const second = r.effective.statements().find((node) => node.id === b);
        const other = second && r.sources.get(second)?.[0]?.applications[0];
        expect(other && [other.line, other.memberIndex, application.slice(other.start, other.end)]).toEqual([2, 1, 'H']);
      }
      const excluded = resolveJunosGroups(parse([...groups, 'set apply-groups [ G H ]',
        'set ' + parent + ' apply-groups-except ' + values, local].join('\n')));
      expect(excluded.unresolved).toEqual([]);
      expect(paths(excluded.effective)).toEqual([local.slice(4)]);
    }
  });
}

test('sibling exceptions never copy an inherited set per child', () => {
  const n = 160;
  const names = Array.from({ length: n }, (_, i) => 'X' + i);
  const children = names.map((name) => 'xe-' + name + ' { apply-groups-except Z; }');
  const doc = parse('groups { G { system { host-name local; } } } apply-groups G; interfaces { apply-groups-except [ ' +
    names.join(' ') + ' ]; ' + children.join(' ') + ' }');
  let copied = 0;
  const original = globalThis.Set;
  try {
    globalThis.Set = new Proxy(original, {
      construct(target, args) {
        if (args[0] instanceof original) copied += args[0].size;
        return Reflect.construct(target, args);
      },
    });
    resolveJunosGroups(doc);
  } finally {
    globalThis.Set = original;
  }
  expect(copied).toBeLessThan(n * 2);
});

for (const operation of ['delete', 'deactivate']) {
  test('surviving bracket child spans follow ' + operation + ' without reviving a removed member', () => {
    for (const list of ['[ G H J ]', '[G H J]']) {
      const line = 'set interfaces apply-groups ' + list;
      const input = ['set groups G interfaces xe-1 description good', 'set groups H interfaces xe-1 link-mode hidden',
        'set groups J interfaces xe-1 mtu 9000', line, operation + ' interfaces apply-groups H'];
      const r = resolveJunosGroups(parse(input.join('\n'), 50));
      expect(r.unresolved).toEqual([]);
      expect(paths(r.effective)).toEqual(['interfaces xe-1 description good', 'interfaces xe-1 mtu 9000']);
      const members = r.effective.statements().filter((n) => !n.children.length)
        .map((n) => r.sources.get(n)?.[0]?.applications[0]);
      expect(members.map((m) => m && [m.line, line.slice(m.start, m.end)])).toEqual([[53, 'G'], [53, 'J']]);
    }
  });
}

test('mixed list and scalar exceptions exclude all selected groups', () => {
  const input = ['set groups G system host-name hidden', 'set groups H system domain-name hidden',
    'set groups J system login message hidden', 'set apply-groups [ G H J ]',
    'set system apply-groups-except [ G H ]', 'set system apply-groups-except J', 'set system services ssh'];
  const r = resolveJunosGroups(parse(input.join('\n')));
  expect(r.unresolved).toEqual([]);
  expect(paths(r.effective)).toEqual(['system services ssh']);
});

test('unrelated groups leave explicit compact statements and repeated scalar values in order', () => {
  const input = [
    'system { services telnet; services ssh root-login deny; services { ssh port 22; ssh root-login allow; } }',
    'system ports { console insecure; console log-out-on-disconnect; auxiliary type vt100; auxiliary disable; }',
    'system { login message "Keep this"; login announcement "Keep that"; internet-options no-source-quench;',
    '  internet-options tcp-drop-synfin-set; root-authentication ssh-rsa key; root-authentication ssh-ed25519 example; }',
    'protocols { bgp group ISP preference 200; bgp group ISP hold-time 30; }',
  ].join('\n');
  const doc = parse(input + '\ngroups { G { snmp { contact ops; } } } apply-groups G;');
  const result = resolveJunosGroups(doc);
  expect(result.unresolved).toEqual([]);
  expect(paths(result.effective)).toEqual([...paths(parse(input)), 'snmp contact ops']);
});

test('compact group and local settings merge by their full paths, in either layout', () => {
  const expected = [
    'system login message "Site login"', 'system login user local uid 122',
    'system ports console insecure', 'system ports console log-out-on-disconnect',
    'system services ssh port 22', 'system services ssh root-login allow',
  ].sort();
  for (const input of [
    'groups { G { system { ports { console log-out-on-disconnect; } services { ssh root-login allow; } login message "Site login"; } } }\n' +
      'apply-groups G; system { ports { console { insecure; } } services { ssh { port 22; } } login { user local { uid 122; } } }',
    'groups { G { system { ports { console { log-out-on-disconnect; } } services { ssh { root-login allow; } } login { message "Site login"; } } } }\n' +
      'apply-groups G; system { ports { console insecure; } services ssh port 22; login user local uid 122; }',
    'groups { G { system ports console log-out-on-disconnect; system services ssh root-login allow; system login message "Site login"; } }\n' +
      'system ports { console insecure; apply-groups G; } system { services ssh { port 22; apply-groups G; } login { user local uid 122; apply-groups G; } }',
    ['groups G system ports console log-out-on-disconnect', 'groups G system services ssh root-login allow',
      'groups G system login message "Site login"', 'apply-groups G', 'system ports console insecure',
      'system services ssh port 22', 'system login user local uid 122'].map((s) => 'set ' + s).join('\n'),
  ]) {
    const doc = parse(input);
    const before = JSON.stringify(doc.roots);
    const r = resolveJunosGroups(doc);
    expect(r.unresolved).toEqual([]);
    expect(paths(r.effective).sort()).toEqual(expected);
    expect(JSON.stringify(doc.roots)).toBe(before);
  }
});

test('compact unsupported group fields are withheld and reported at the application, preserving local fields', () => {
  for (const field of ['ports auxiliary disable', 'root-authentication ssh-rsa key',
    'internet-options icmpv4-rate-limit packet-rate 100', 'services ssh protocol-version v2']) {
    for (const input of [
      'groups { G { system { ' + field + '; } } }\napply-groups G;\nsystem { ports console log-out-on-disconnect; }',
      'set groups G system ' + field + '\nset apply-groups G\nset system ports console log-out-on-disconnect',
    ]) {
      const r = resolveJunosGroups(parse(input, 10));
      expect(r.unresolved).toEqual([{ line: 11, reason: 'unsupported-path' }]);
      expect(paths(r.effective)).toEqual(['system ports console log-out-on-disconnect']);
    }
  }
});

test('compact protected settings retain physical word spans and local precedence', () => {
  const lines = [
    'groups { G {', '  protect: system services ssh root-login allow;',
    '  system { protect: login message "Site login"; }', '} }', 'apply-groups G;',
  ];
  const doc = parse(lines.join('\n'), 40);
  const r = resolveJunosGroups(doc);
  expect(r.unresolved).toEqual([]);
  const leaves = r.effective.statements().filter((node) => !node.children.length);
  expect(leaves.map((node) => node.id)).toEqual(['root-login allow', 'message "Site login"']);
  for (const leaf of leaves) {
    const source = r.sources.get(leaf)?.[0];
    if (!source) throw new Error('missing compact origin');
    expect(doc.statements()).toContain(source.node);
    expect(source.applications[0]?.line).toBe(44);
    expect(lines[source.line - 40]?.slice(source.start, source.end)).toBe(leaf.id);
    expect(leaf.loc.startLine).toBe(source.line);
  }
  const local = resolveJunosGroups(parse(lines.join('\n') + '\nsystem { services ssh root-login deny; }'));
  expect(paths(local.effective).sort()).toEqual(['system login message "Site login"', 'system services ssh root-login deny']);
});

test('compact application and exclusion directives bind at the written scope', () => {
  const group = 'groups { G { system services ssh root-login allow; system host-name ignored; } }\n';
  for (const line of ['system services ssh apply-groups G;', 'system { services ssh apply-groups G; }']) {
    const r = resolveJunosGroups(parse(group + line, 20));
    expect(r.unresolved).toEqual([]);
    expect(paths(r.effective)).toEqual(['system services ssh root-login allow']);
    const source = r.sources.get(r.effective.statements().at(-1)!)?.[0];
    const app = source?.applications[0];
    expect(app?.line).toBe(21);
    expect(line.slice(app?.start, app?.end)).toBe('G');
  }
  const excluded = resolveJunosGroups(parse(group + 'apply-groups G; system services ssh apply-groups-except G;'));
  expect(excluded.unresolved).toEqual([]);
  expect(paths(excluded.effective)).not.toContain('system services ssh root-login allow');
  for (const line of ['system { login message "apply-groups"; }', 'system { host-name apply-groups; }']) {
    const doc = parse(group + line);
    expect(resolveJunosGroups(doc).effective).toBe(doc);
  }
});

test('protected compact credentials use physical leaves for source spans and masking', () => {
  const marker = 'Sample' + 'Value_8T3';
  for (const [path, leaf] of [
    ['protect: system radius-server 192.0.2.1 secret ', 'secret '],
    ['system { protect: tacplus-server 192.0.2.1 secret ', 'secret '],
    ['protect: system root-authentication encrypted-password ', 'encrypted-password '],
  ] as const) {
    const line = '  ' + path + marker + ';' + (path.includes('{') ? ' }' : '');
    const doc = parse('groups { G {\n' + line + '\n} }\napply-groups G;\nsystem { host-name leaf; }', 30);
    const result = resolveJunosGroups(doc);
    const n = result.effective.statements().find((node) => node.id === leaf + marker);
    if (!n) throw new Error('missing credential setting');
    const source = result.sources.get(n)?.[0];
    if (!source) throw new Error('missing credential source');
    expect(result.unresolved).toEqual([]);
    expect(source.line).toBe(31);
    expect(line.slice(source.start, source.end)).toBe(n.id);
    expect(doc.statements()).toContain(source.node);
    const secrets = SecretIndex.of(doc);
    expect(secrets.maskedLine(31)).not.toContain(marker);
    const masks = inheritedMasks(result, secrets);
    expect(masks.text(n, n.id)).toContain('****');
    expect(masks.text(result.effective.topLevel()[0]!, marker)).not.toContain(marker);
  }
});

test('compact applications at known unsupported boundaries are partial, not free-text matches', () => {
  const group = 'groups { G { system ntp server 192.0.2.1; } }\n';
  for (const [reason, scope] of [
    ['unsupported-path', 'system { ntp apply-groups G; }'],
    ['unsupported-path', 'system { ntp { apply-groups G; } }'],
    ['unsupported-path', 'system syslog apply-groups G;'],
    ['unsupported-path', 'system { login { user foo apply-groups G; } }'],
    ['unsupported-path', 'protect: system login user "operator" apply-groups G;'],
    ['unsupported-path', 'system { login { user foo { apply-groups G; } } }'],
    ['logical-system', 'logical-systems L system apply-groups G;'],
    ['logical-system', 'logical-systems { L { system { apply-groups G; } } }'],
  ] as const) {
    const r = resolveJunosGroups(parse(group + scope + '\nsystem { host-name local; }', 5));
    expect(r.unresolved).toEqual([{ line: 6, reason }]);
    expect(paths(r.effective)).toContain('system host-name local');
    expect(paths(r.effective).join(' ')).not.toContain('192.0.2.1');
  }
  for (const scope of [
    'system { login message apply-groups G; }', 'interfaces { ge-0/0/1 description "apply-groups G"; }',
    'system { login { user foo full-name "apply-groups G"; } }',
    'system { login { user apply-groups class guest; } }',
    'system { login { user foo "apply-groups" G; } }',
    'system { login { user foo full-name apply-groups G; } }',
  ]) {
    const doc = parse(group + scope);
    const r = resolveJunosGroups(doc);
    expect(r.effective).toBe(doc);
    expect(r.unresolved).toEqual([]);
  }
});

for (const scope of ['routing-instances', 'system login user abc', 'logical-systems L system']) {
  test('unsupported set applications retain every physical line at ' + scope, () => {
    const text = ['A', '[ B C ]'].map((value) => 'set ' + scope + ' apply-groups ' + value).join('\n');
    const r = resolveJunosGroups(parse(text, 20));
    const reason = scope.startsWith('logical-systems') ? 'logical-system' : 'unsupported-path';
    expect(r.unresolved).toEqual([{ line: 20, reason }, { line: 21, reason }]);
  });
}

for (const format of ['set', 'brace'] as const) {
  test('excluded members at unsupported parents leave only unexcluded application lines / ' + format, () => {
    const input = format === 'set' ? [
      'set system apply-groups-except [ A C ]',
      'set system ntp apply-groups A',
      'set system ntp apply-groups [ A B ]',
      'set system ntp apply-groups C',
      'set system host-name local',
    ] : [
      'system { apply-groups-except [ A C ]; ntp {',
      'apply-groups A;',
      'apply-groups [ A B ];',
      'apply-groups C;',
      '} host-name local; }',
    ];
    const r = resolveJunosGroups(parse(input.join('\n'), 20));
    expect(r.unresolved).toEqual([{ line: 22, reason: 'unsupported-path' }]);
    expect(paths(r.effective)).toContain('system host-name local');
  });

  test('fully excluded members at unsupported parents produce no warning / ' + format, () => {
    const input = format === 'set' ? [
      'set logical-systems L system apply-groups-except [ A B ]',
      'set logical-systems L system apply-groups A',
      'set logical-systems L system apply-groups B',
    ] : [
      'logical-systems { L { system { apply-groups-except [ A B ];',
      'apply-groups A;',
      'apply-groups B; } } }',
    ];
    const r = resolveJunosGroups(parse(input.join('\n'), 20));
    expect(r.unresolved).toEqual([]);
    expect(r.advice).toBeUndefined();
  });
}
