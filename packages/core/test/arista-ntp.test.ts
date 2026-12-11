import { describe, expect, test } from 'bun:test';
import { ConfigDocument, IncrementalParser, SchemaAwareParser, SecretIndex, getVendor, scan, type IRule } from '../src';
import { expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const eos = 'arista-eos';
const vendor = getVendor(eos);
const marker = 'example-q92rm';
const key = 'ntp authentication-key 7 md5 ' + marker;
const profile = 'ntp serve ssl profile example-nts';
const settings = [
  'ntp authenticate',
  key,
  'ntp local',
  'ntp local stratum 4',
  'ntp local-interface vrf BLUE Vlan25',
  'NTP\tSERVER vrf BLUE 192.0.2.41 prefer key 7',
  'ntp trusted-key 7',
  'ntp serve all',
];

describe('Arista NTP settings', () => {
  test.each(settings)('%s ends an interface and has no body', (setting) => {
    for (const indent of ['', '   ']) {
      const text = ['interface Ethernet1', indent + 'shutdown', setting, 'hostname example-leaf'].join(indent ? '\r\n' : '\n');
      const doc = parsedDocument(eos, text);
      const [port, shutdown, header, host] = doc.statements();
      if (!port || !shutdown || !header || !host) throw new Error('missing statement');
      expect(doc.parentOf(shutdown)).toBe(port);
      expect(doc.topLevel()).toEqual([port, header, host]);
      expect(header).toMatchObject({ type: 'section', children: [], blockDepth: 0, loc: { startLine: 2, endLine: 2 } });
      expect(doc.lineTable()?.statementAt(2)).toBe(header);
      expect(doc.lineTable()?.statementAt(3)).toBe(host);
      expect(doc.parentOf(host)?.type).toBe('virtual_root');
      expect(host.placedBy).toBeUndefined();
      expect(doc.uncertainTopLevel(host)).toBe(false);
      expect(doc.hierarchy()).toBe(indent ? 'indentation' : 'schema');
    }
  });

  test.each(['ntp serve', profile])('%s stays under an indented interface', (command) => {
    const text = ['interface Vlan25', '  ' + command, '  shutdown', 'ntp serve all', 'hostname example-leaf'].join('\n');
    const doc = parsedDocument(eos, text);
    const [port, serve, shutdown, global, host] = doc.statements();
    if (!port || !serve || !shutdown || !global || !host) throw new Error('missing statement');
    expect(doc.topLevel()).toEqual([port, global, host]);
    expect(port.children).toEqual([serve, shutdown]);
    for (const child of port.children) {
      expect(child.type).toBe('command');
      expect(child.placedBy).toBeUndefined();
      expect(doc.parentOf(child)).toBe(port);
      expect(doc.lineTable()?.statementAt(child.loc.startLine)).toBe(child);
    }
  });

  test('a flat interface owns an adjacent bare serving command at the end of input', () => {
    for (const command of ['ntp serve', 'NTP\tSERVE']) {
      for (const after of [[], ['!'], [''], ['! note', '!']]) {
        const text = ['interface Vlan25', command, ...after].join('\r\n');
        const doc = parsedDocument(eos, text);
        const [port, serve] = doc.statements();
        if (!port || !serve) throw new Error('missing serving command');
        expect(port.children).toEqual([serve]);
        expect(serve.type).toBe('command');
        expect(serve.blockDepth).toBeUndefined();
        expect(serve.placedBy).toBe('schema');
        expect(doc.parentOf(serve)).toBe(port);
        expect(doc.lineTable()?.statementAt(1)).toBe(serve);
      }
    }
  });

  test.each(['shutdown', 'NO\tSHUTDOWN'])('a final flat %s and bare serving command share their interface', (state) => {
    const text = ['interface Vlan25', 'ntp serve', state, '!'].join('\r\n');
    const doc = parsedDocument(eos, text);
    const [port, serve, command] = doc.statements();
    if (!port || !serve || !command) throw new Error('missing interface commands');
    expect(doc.topLevel()).toEqual([port]);
    expect(port.children).toEqual([serve, command]);
    expect(serve).toMatchObject({ type: 'command', placedBy: 'schema', children: [] });
    expect(serve.blockDepth).toBeUndefined();
    expect(doc.parentOf(command)).toBe(port);
    expect(doc.lineTable()?.statementAt(2)).toBe(command);
  });

  test('a final run of adjacent state commands shares the interface in source order', () => {
    const lines = ['interface Vlan25', 'ntp serve', 'shutdown', 'NO\tSHUTDOWN', 'shutdown', '!'];
    const doc = parsedDocument(eos, lines.join('\r\n'));
    const [port, ...commands] = doc.statements();
    if (!port) throw new Error('missing interface');
    expect(doc.topLevel()).toEqual([port]);
    expect(port.children).toEqual(commands);
    expect(commands.map((node) => node.id)).toEqual(['ntp serve', 'shutdown', 'NO SHUTDOWN', 'shutdown']);
    for (const [i, command] of commands.entries()) {
      expect(command).toMatchObject({ type: 'command', placedBy: 'schema', children: [] });
      expect(doc.parentOf(command)).toBe(port);
      expect(doc.lineTable()?.statementAt(i + 1)).toBe(command);
    }
  });

  test('a gap, indentation, profile or later section keeps the serving header', () => {
    for (const tail of [
      ['ntp serve', '!', 'shutdown'], ['ntp serve', '  shutdown'], [profile, 'shutdown'],
      ['ntp serve', 'shutdown', '!', 'no shutdown'], ['ntp serve', 'shutdown', '', 'no shutdown'],
      ['ntp serve', 'shutdown', '  no shutdown'], ['ntp serve', 'shutdown', 'no shutdown extra'],
      ['ntp serve', 'shutdown', 'no shutdown', 'interface Vlan26'],
      ['ntp serve', 'shutdown extra'], ['ntp serve', 'shutdown', 'interface Vlan26'],
    ]) {
      const doc = parsedDocument(eos, ['interface Vlan25', ...tail].join('\n'));
      expect(doc.byFirstWord('ntp')[0]?.type).toBe('section');
    }
  });

  test.each(['', '  '])('a clipped serving header retains a password after shutdown (indent %j)', (indent) => {
    const lines = ['interface Vlan25', 'ntp serve', 'shutdown', indent + 'password AAA ' + marker];
    const original = parsedDocument(eos, lines.join('\n'));
    const roots = structuredClone(original.roots.filter((node) => node.id === 'ntp serve'));
    const copy = ConfigDocument.from({ roots, vendor, startLine: 1, text: lines.slice(1).join('\n') });
    expect(copy.firstStatement()?.children[0]?.id).toBe('shutdown');
    expect(SecretIndex.of(copy).maskedLine(3)).toBe(indent + 'password **** ****');
  });

  test.each(['', '  '])('a copied serving header keeps a secret after multiple states (indent %j)', (indent) => {
    const lines = ['interface Vlan25', 'ntp serve', 'shutdown', 'no shutdown', indent + 'password AAA ' + marker];
    const original = parsedDocument(eos, lines.join('\n'));
    const roots = structuredClone(original.roots.filter((node) => node.id === 'ntp serve'));
    const copy = ConfigDocument.from({ roots, vendor, startLine: 1, text: lines.slice(1).join('\n') });
    expect(copy.firstStatement()?.children[1]?.id).toBe('no shutdown');
    expect(SecretIndex.of(copy).maskedLine(4)).toBe(indent + 'password **** ****');
  });

  test('edits to the last interface state agree with a full parse', () => {
    const parser = new IncrementalParser({ vendor });
    const lines = ['router bgp 64512', 'interface Vlan25', 'ntp serve', 'shutdown'];
    const run = [...lines, 'no shutdown', 'shutdown'];
    const edits = [lines, run, run.with(4, '!'), run, run.with(4, '  no shutdown'), run,
      [...run, '  password AAA ' + marker], run, [...run, 'interface Vlan26'], run, lines, [...lines, 'interface Vlan26'], lines, lines.with(3, 'no shutdown'),
      lines.with(3, '  shutdown'), lines, [...lines, 'password AAA ' + marker], lines, lines.with(2, profile)];
    for (const [index, edit] of edits.entries()) {
      const text = edit.join('\n');
      expect(parser.parseDocument('example', text, index + 1).roots).toEqual(parsedDocument(eos, text).roots);
    }
  });

  test('a flat serving header keeps its group when it has children or no adjacent interface', () => {
    for (const gap of [[], ['!'], ['exit'], ['shutdown'], ['description example-port'], ['  shutdown']]) {
      const text = ['interface Vlan25', ...gap, 'ntp serve', 'ip ospf authentication-key ' + marker].join('\n');
      const doc = parsedDocument(eos, text);
      const serve = doc.byFirstWord('ntp')[0];
      if (!serve) throw new Error('missing serving header');
      expect(serve.type).toBe('section');
      if (gap.length === 0) expect(serve.children[0]?.id).toContain(marker);
    }
  });

  test('a bare serving command needs an adjacent interface and a clear end', () => {
    for (const gap of ['', '!', '! example comment', 'exit', 'shutdown', '  shutdown']) {
      const text = ['interface Vlan25', gap, 'ntp serve'].join('\n');
      expect(parsedDocument(eos, text).byFirstWord('ntp')[0]?.type).toBe('section');
    }
    const mixed = ['router bgp 64512', '  router-id 192.0.2.1', 'interface Vlan25', 'ntp serve', 'shutdown'];
    expect(parsedDocument(eos, mixed.join('\n')).byFirstWord('ntp')[0]?.type).toBe('section');
  });

  test('a later virtual root still masks listed keys in filtered copies', () => {
    const text = ['interface Vlan25', 'ntp serve', 'ntp serve all', 'hostname example-leaf',
      'ip ospf authentication-key ' + marker].join('\r\n');
    const roots = new SchemaAwareParser({ vendor, startLine: 23 }).parse(text);
    for (const source of [text, undefined]) {
      for (const filtered of [false, true]) {
        const copy = structuredClone(roots).filter((node) => !filtered || node.id !== 'interface Vlan25');
        const doc = ConfigDocument.from({ roots: copy, text: source, startLine: 23 });
        const host = doc.byFirstWord('hostname')[0];
        const listed = doc.byFirstWord('ip')[0];
        const anchor = host && doc.parentOf(host);
        if (!host || !listed || !anchor) throw new Error('missing loose statements');
        expect(anchor.type).toBe('virtual_root');
        const result = SecretIndex.of(doc).maskResult({
          ruleId: 'T-SERVE', passed: false, level: 'warning', nodeId: host.id, loc: host.loc,
          message: 'Review example-leaf', remediation: 'Replace ' + listed.id,
        }, anchor);
        expect(result.remediation).toContain('ip ospf authentication-key');
        expect(result.remediation).not.toContain(marker);
        expect(result.message).toBe('Review example-leaf');
      }
    }
  });

  test('clipping all interfaces from an excerpt preserves masking after a serving header', () => {
    for (const end of [['exit'], ['end'], ['interface Vlan26', 'exit']]) {
      const lines = ['interface Vlan25', 'ntp serve', ...end, 'password AAA ' + marker];
      const roots = new SchemaAwareParser({ vendor }).parse(lines.join('\n'));
      const copy = roots.filter((node) => !node.id.startsWith('interface '));
      const first = copy[0]?.loc.startLine;
      if (first === undefined) throw new Error('missing excerpt');
      for (const text of [lines.slice(first).join('\n'), undefined]) {
        const doc = ConfigDocument.from({ roots: structuredClone(copy), startLine: first, text });
        const password = doc.byFirstWord('password')[0];
        if (!password) throw new Error('missing password statement');
        const index = SecretIndex.of(doc);
        expect(index.maskedId(password)).not.toContain(marker);
        if (text) expect(index.maskedLine(password.loc.startLine)).not.toContain(marker);
        expect(doc.firstStatement()?.id).toBe('ntp serve');
      }
    }
  });

  test('editing an adjacent bare serving command or its boundary agrees with a full parse', () => {
    const lines = ['router bgp 64512', 'interface Vlan25', 'ntp serve', '!'];
    const parser = new IncrementalParser({ vendor });
    parser.parseDocument('example', lines.join('\n'), 1);
    const edits = [lines.with(3, 'shutdown'), lines, [...lines, 'interface Vlan7'], lines,
      lines.with(1, '!'), lines, lines.with(2, 'ntp serve all')];
    for (const [i, edit] of edits.entries()) {
      const text = edit.join('\n');
      expect(parser.parseDocument('example', text, i + 2).roots).toEqual(parsedDocument(eos, text).roots);
    }
  });

  test('a serving profile is global after an explicit boundary or outside an interface', () => {
    for (const prefix of [[], ['ntp serve all'], ['interface Vlan25', '  shutdown'], ['interface Vlan25', '!'],
      ['interface Vlan25', 'exit'], ['interface Vlan25', 'ntp serve', '!']]) {
      const doc = parsedDocument(eos, [...prefix, profile, 'hostname example-switch'].join('\n'));
      const header = doc.statements().at(-2);
      expect(header).toMatchObject({ id: profile, type: 'section', blockDepth: 0, children: [] });
      expect(doc.topLevel().at(-1)?.id).toBe('hostname example-switch');
    }
  });

  test('a clearly global quoted profile is a leaf', () => {
    for (const name of ['"example-nts"', "'example nts'"]) {
      const command = 'ntp serve ssl profile ' + name;
      for (const prefix of [[], ['interface Vlan25', '!']]) {
        const doc = parsedDocument(eos, [...prefix, command, 'hostname example-switch'].join('\n'));
        const [header, host] = doc.topLevel().slice(-2);
        expect(header).toMatchObject({ id: command, lexicalScope: 'serving', children: [] });
        expect(host?.id).toBe('hostname example-switch');
      }
    }
  });

  test('empty, malformed and ambiguous quoted profiles keep their original grouping', () => {
    for (const name of ['""', "''", '"   "', '" example"', '"unclosed', '"escaped\\"', '"example" other']) {
      const command = 'ntp serve ssl profile ' + name;
      const doc = parsedDocument(eos, [command, 'hostname example-switch'].join('\n'));
      expect(doc.firstStatement()?.lexicalScope).toBeUndefined();
      expect(doc.firstStatement()?.children[0]?.id).toBe('hostname example-switch');
    }
    const doc = parsedDocument(eos, ['interface Vlan25', 'ntp serve ssl profile "example-nts"', 'shutdown'].join('\n'));
    expect(doc.topLevel().at(-1)?.lexicalScope).toBeUndefined();
    expect(doc.topLevel().at(-1)?.children[0]?.id).toBe('shutdown');
  });

  test('a flat profile with either reading retains its original scope', () => {
    for (const gap of [[], [''], ['! example comment'], ['! sentriflow-disable-next-line EXAMPLE']]) {
      const doc = parsedDocument(eos, ['interface Vlan25', ...gap, profile, 'description example-port'].join('\n'));
      expect(doc.topLevel().at(-1)?.id).toBe(profile);
      expect(doc.topLevel().at(-1)?.children[0]?.id).toBe('description example-port');
    }
  });

  test('an overlapping flat interface command does not establish a global profile', () => {
    for (const command of ['vrf blue', 'spanning-tree portfast', 'ip pim sparse-mode', 'ptp enable', 'lldp receive',
      'ntp serve', 'no ntp serve', 'default ntp serve']) {
      const lines = ['interface Vlan25', command, profile, 'description example-port'];
      const doc = parsedDocument(eos, lines.join('\n'));
      const setting = doc.statements().at(-2);
      expect(setting?.id).toBe(profile);
      expect(setting?.lexicalScope).toBeUndefined();
      expect(setting?.children[0]?.id).toBe('description example-port');
    }
  });

  test.each([profile, 'ntp serve ssl profile "example nts"'])(
    'an edit beneath a flat profile retains the scope seen by a full parse (%s)', (header) => {
      const lines = ['router bgp 64512', 'interface Ethernet1', header, 'shutdown', 'ntp serve all', 'interface Ethernet7'];
      for (const command of ['description example-next', 'ntp serve', '  shutdown', 'ntp serve ssl profile "example nts"']) {
        const parser = new IncrementalParser({ vendor });
        parser.parseDocument('example', lines.join('\n'), 1);
        const text = lines.with(3, command).join('\n');
        const edited = parser.parseDocument('example', text, 2);
        expect(edited.roots).toEqual(parsedDocument(eos, text).roots);
      }
    });

  test('an edit before loose commands rechecks the following profile', () => {
    const lines = ['router bgp 64512', '  router-id 192.0.2.1', 'interface Vlan25', 'shutdown',
      profile, 'description example-port', 'ntp serve all', 'interface Ethernet2', 'interface Ethernet3'];
    const parser = new IncrementalParser({ vendor });
    parser.parseDocument('example', lines.join('\n'), 1);
    const text = lines.with(2, '!').join('\n');
    const edited = parser.parseDocument('example', text, 2);
    expect(edited.roots).toEqual(parsedDocument(eos, text).roots);
  });

  test('a global profile keeps a quoted key masked in copies without a vendor', () => {
    const text = ['interface Vlan25', '!', profile, 'ip ospf authentication-key ' + marker].join('\r\n');
    const roots = new SchemaAwareParser({ vendor, startLine: 31 }).parse(text);
    for (const source of [text, undefined]) {
      const doc = ConfigDocument.from({ roots: structuredClone(roots), text: source, startLine: 31 });
      const node = doc.byFirstWord('ntp')[0];
      if (!node) throw new Error('missing serving profile');
      expect(node.lexicalScope).toBe('serving');
      const result = SecretIndex.of(doc).maskResult({
        ruleId: 'T-SERVE', passed: false, level: 'warning', nodeId: node.id, loc: node.loc,
        message: 'Review "' + marker + '"', remediation: "Replace '" + marker + "'",
      }, node);
      expect(JSON.stringify(result)).not.toContain(marker);
    }
    expectHiddenEverywhere(eos, text, [marker]);
  });

  test('an explicit boundary leaves the next statement at the root', () => {
    for (const end of ['!', 'exit']) {
      const doc = parsedDocument(eos, ['ntp serve all', end, 'hostname example-leaf'].join('\r\n'));
      const host = doc.topLevel().at(-1);
      if (!host) throw new Error('missing hostname');
      expect(host.id).toBe('hostname example-leaf');
      expect(doc.lineTable()?.statementAt(2)).toBe(host);
      expect(doc.uncertainTopLevel(host)).toBe(false);
    }
  });

  test('a flat serving fragment still masks quoted values in a finding on its header', () => {
    for (const command of ['ntp serve', profile]) {
      const doc = parsedDocument(eos, ['interface Vlan25', command, 'password ' + marker].join('\n'));
      const node = doc.byFirstWord('ntp')[0];
      if (!node) throw new Error('missing NTP statement');
      const result = SecretIndex.of(doc).maskResult({
        ruleId: 'T-SERVE', passed: false, level: 'warning', nodeId: node.id, loc: node.loc,
        message: 'Review "' + marker + '"', remediation: 'Replace "' + marker + '"',
      }, node);
      expect(JSON.stringify(result)).not.toContain(marker);
    }
  });

  test('only the documented positive forms change scope', () => {
    for (const other of ['serve all extra', 'serve ssl profile', 'serve ssl profile ""', 'serve unknown', 'server-group example', 'server', 'locality', 'authenticate extra']) {
      const doc = parsedDocument(eos, 'interface Ethernet1\nntp ' + other + '\nhostname example-leaf');
      expect(doc.topLevel().at(-1)?.children[0]?.id).toBe('hostname example-leaf');
    }
    const commands = ['no ntp serve', 'default ntp serve', 'no ntp serve all', 'shutdown'];
    const doc = parsedDocument(eos, ['interface Ethernet1', ...commands].join('\n'));
    expect(doc.firstStatement()?.children.map((node) => node.id)).toEqual(commands);
    const nested = parsedDocument(eos, 'interface Ethernet1\n  ntp server 192.0.2.44\n  shutdown');
    expect(nested.firstStatement()?.children.map((node) => node.type)).toEqual(['command', 'command']);
  });

  test('authentication keys, detached passwords and suppressions retain their scopes', () => {
    const text = ['interface Ethernet1', '  ntp serve', '  ' + profile, '  shutdown', ...settings, 'password AAA example-p9q2m',
      '! sentriflow-disable-next-line T-HOST', 'hostname example-leaf'].join('\n');
    const rule: IRule = {
      id: 'T-HOST',
      metadata: { level: 'warning', obu: 'test', owner: 'test' },
      check: (node) => node.id.startsWith('hostname ') ? {
        passed: false, ruleId: 'T-HOST', level: 'warning', loc: node.loc, nodeId: node.id, message: 'Review host',
      } : [],
    };
    const { document, results, suppressed, directiveWarnings } = scan(text, { vendor, rules: { forVendor: () => [rule] } });
    expect(document?.topLevel().at(-1)?.id).toBe('hostname example-leaf');
    expect(results).toHaveLength(0);
    expect(suppressed).toHaveLength(1);
    expect(directiveWarnings).toEqual([]);
    expectHiddenEverywhere(eos, text, [marker, 'example-p9q2m']);
  });

  test('copied statements keep the lexical scope with and without the key header', () => {
    const lines = [key, 'hostname example-switch', 'description ' + marker, 'password AAA example-p9q2m'];
    const text = lines.join('\r\n');
    for (const origin of [0, 31]) {
      const roots = new SchemaAwareParser({ vendor, startLine: origin }).parse(text);
      for (const keepHeader of [true, false]) {
        const copy = roots.filter((node) => keepHeader || node.children.length);
        const first = copy[0]?.loc.startLine;
        if (first !== origin + (keepHeader ? 0 : 1)) throw new Error('unexpected excerpt');
        for (const source of [undefined, lines.slice(first - origin).join('\r\n')]) {
          const doc = ConfigDocument.from({ roots: structuredClone(copy), text: source, startLine: first });
          const host = doc.byFirstWord('hostname')[0];
          const password = doc.byFirstWord('password')[0];
          const parent = doc.roots.find((node) => node.children.length);
          if (!parent || !host || !password) throw new Error('missing excerpt statements');
          const index = SecretIndex.of(doc);
          expect(index.maskedId(password)).not.toContain('example-p9q2m');
          if (source) expect(index.maskedLine(origin + 3)).not.toContain('example-p9q2m');
          const result = index.maskResult({
            ruleId: 'T-CHILD', passed: false, level: 'warning', nodeId: host.id, loc: host.loc,
            message: 'Review ' + marker, remediation: 'Replace ' + marker,
          }, parent);
          expect(JSON.stringify(result)).not.toContain(marker);
        }
      }
    }
  });

  test('edits between global and per-interface forms match a full parse', () => {
    const port = ['interface Ethernet2', '  description example-port'];
    const lines = [...port, ...port, 'interface Vlan25', '  ntp serve', '  shutdown', key, 'password AAA example-p9q2m', ...port, ...port];
    for (const edit of [lines.with(5, '  ' + profile), lines.with(5, 'ntp serve all'), lines.with(7, 'ntp serve'), lines.toSpliced(5, 0, '!')]) {
      const parser = new IncrementalParser();
      parser.parseDocument(eos, lines.join('\n'), 1, vendor);
      const text = edit.join('\n');
      const updated = parser.parseDocument(eos, text, 2, vendor);
      const full = parsedDocument(eos, text);
      expect(updated.roots).toEqual(full.roots);
      const index = SecretIndex.of(updated);
      const expected = SecretIndex.of(full);
      for (const [i] of edit.entries()) expect(index.maskedLine(i)).toBe(expected.maskedLine(i));
    }
  });
});
