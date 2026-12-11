import { resolveJunosGroups } from '../src/engine/junosInheritance';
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
      // Task 3 replaces this diagnostic assertion with the published paths.
      expect(result.unresolved.map((u) => u.reason)).toContain(sample.reason);
      const actual = paths(result.effective);
      if (sample.reason === 'exclusion') {
        for (const expected of sample.expected) expect(actual).toContain(expected);
      }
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
  ['nested-group', 'groups { G { apply-groups H; } H { apply-groups G; } } apply-groups G;',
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
  expect(result.unresolved).toContainEqual({ line: 2, reason: 'exclusion' });
  expect(paths(result.effective)).toEqual(['system name-server']);
});

for (const setting of ['system name-server <*>', 'snmp interface <*>']) {
  test('wildcards cannot create a literal list member in ' + setting, () => {
    const result = resolveJunosGroups(parse('set groups G ' + setting + '\nset apply-groups G'));
    expect(result.unresolved).toContainEqual({ line: 1, reason: 'wildcard' });
    expect(paths(result.effective).join(' ')).not.toContain('<*>');
  });
}

test('nested applications encountered before the target path remain explicit', () => {
  const result = resolveJunosGroups(parse('set groups G apply-groups H\nset groups H system host-name yes\nset system apply-groups G'));
  expect(result.unresolved).toContainEqual({ line: 2, reason: 'nested-group' });
  expect(paths(result.effective)).toEqual(['system']);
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
