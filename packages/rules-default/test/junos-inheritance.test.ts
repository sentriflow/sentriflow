import { expect, spyOn, test } from 'bun:test';
import { ConfigDocument, JuniperJunOSSchema as vendor, RuleEngine, RuleSet, SchemaAwareParser, SecretIndex, scan, scanDocument } from '@sentriflow/core';
import type { IRule, RuleResult } from '@sentriflow/core';
import { scanInline } from '../../core/src/scan';
import { allRules } from '../src';

const select = (...ids: string[]) => ids.map((id) => {
  const rule = allRules.find((r) => r.id === id);
  if (!rule) throw new Error('Missing rule ' + id);
  return rule;
});
const system = select('JUN-SYS-001', 'JUN-SYS-002', 'JUN-DATA-003', 'JSON-JUNOS-003', 'JUN-MGMT-004', 'JUN-MGMT-008');
const options = { vendor, rules: new RuleSet(system) };
const failures = (results: RuleResult[]) => results.filter((r) => !r.passed);
const parse = (input: string) => new SchemaAwareParser({ vendor }).parse(input);
const marker = 'LabOnlyZXA82';
const settings = [
  'root-authentication encrypted-password "$6$examplehash"', 'services ssh', 'internet-options no-source-quench',
  'internet-options tcp-drop-synfin-set', 'login message "Restricted"', 'authentication-order radius',
  'radius-server 192.0.2.1 secret ' + marker, 'ports console log-out-on-disconnect',
];
const brace = 'root-authentication { encrypted-password "$6$examplehash"; } services { ssh; } ' +
  'internet-options { no-source-quench; tcp-drop-synfin-set; } login { message "Restricted"; } ' +
  'authentication-order radius; radius-server { 192.0.2.1 { secret ' + marker + '; } } ports { console { log-out-on-disconnect; } }';

for (const form of ['brace', 'set']) {
  const group = form === 'set' ? settings.map((s) => 'set groups G system ' + s).join('\n') + '\nset apply-groups G'
    : 'groups { G { system { ' + brace + ' } } }\napply-groups G;';
  const explicit = form === 'set' ? settings.map((s) => 'set system ' + s).join('\n') : 'system { ' + brace + ' }';
  const local = form === 'set' ? 'set system host-name leaf' : 'system { host-name leaf; }';
  const minimal = form === 'set' ? 'set groups G system host-name leaf\nset apply-groups G' : 'groups { G { system { host-name leaf; } } }\napply-groups G;';

  test(form + ': group-only and merged settings reach TypeScript and JSON checks like explicit settings', () => {
    const summarize = (results: RuleResult[]) => results.map((r) => [r.ruleId, r.passed, r.message]);
    const reference = scan(explicit, options);
    expect(reference.results).toHaveLength(system.length);
    expect(failures(reference.results)).toEqual([]);
    for (const input of [group, group + '\n' + local]) {
      const roots = parse(input);
      const original = JSON.stringify(roots);
      const engine = new RuleEngine();
      const doc = ConfigDocument.from({ roots, text: input, vendor });
      for (const out of [engine.run(roots, system), engine.run(doc), scanDocument(doc, options).results,
        scan(input, options).results, scanInline(input, options).results]) {
        expect(summarize(out)).toEqual(summarize(reference.results));
        expect(JSON.stringify(out)).not.toContain(marker);
      }
      expect(JSON.stringify(roots)).toBe(original);
      expect(scanDocument(doc, options).document).toBe(doc);
    }
  });

  test(form + ': group-only omissions are judged at the source, with snippet offsets preserved', () => {
    const r = scan(minimal, { ...options, startLine: 40 });
    expect(failures(r.results).map((f) => f.ruleId).sort()).toEqual(system.map((rule) => rule.id).sort());
    expect(r.results.every((f) => f.loc?.startLine === 40)).toBe(true);
    expect(r.document?.topLevel().map((n) => n.id)).toEqual(['groups', 'apply-groups G']);
    const plain = [...parse(minimal)];
    expect(failures(new RuleEngine().run(plain, system))).toEqual([]);
  });

  test(form + ': local settings override inherited root-login, inactive leaves are ignored', () => {
    const rules = new RuleSet(select('JUN-MGMT-003'));
    const base = form === 'set' ? 'set groups G system services ssh root-login allow\nset apply-groups G'
      : 'groups { G { system { services { ssh { root-login allow; } } } } }\napply-groups G;';
    const override = form === 'set' ? 'set system services ssh root-login deny' : 'system { services { ssh { root-login deny; } } }';
    const inactive = form === 'set' ? override + '\ndeactivate system services ssh root-login' : override.replace('root-login', 'inactive: root-login');
    expect(failures(scan(base + '\n' + override, { vendor, rules }).results)).toEqual([]);
    expect(failures(scan(base + '\n' + inactive, { vendor, rules }).results)).toMatchObject([{ loc: { startLine: 0 } }]);
  });
}

test('conflicting source-quench flags cannot confirm the ICMP setting', () => {
  // Juniper's junos-conf-system YANG defines source-quench-choice as two alternate empty leaves.
  // https://github.com/Juniper/yang/blob/7a619c35c7d59d87fc224d96bd215aaa4e02ed25/18.4/18.4R3/junos/conf/junos-conf-system%402019-01-01.yang#L4366-L4375
  const rules = new RuleSet(select('JUN-DATA-003'));
  const check = (input: string) => scan(input, { vendor, rules }).results;
  for (const [local, inherited] of [['source-quench', 'no-source-quench'], ['no-source-quench', 'source-quench']]) {
    const brace = [
      'groups { BASE { system { internet-options { ' + inherited + '; tcp-drop-synfin-set; } } } }',
      'apply-groups BASE;',
      'system { internet-options { ' + local + '; } }',
    ].join('\n');
    const set = [
      'set groups BASE system internet-options ' + inherited,
      'set groups BASE system internet-options tcp-drop-synfin-set',
      'set apply-groups BASE',
      'set system internet-options ' + local,
    ].join('\n');
    const explicit = [
      'set system internet-options ' + inherited,
      'set system internet-options ' + local,
      'set system internet-options tcp-drop-synfin-set',
    ].join('\n');
    for (const input of [brace, set, explicit]) {
      expect(check(input)).toMatchObject([{ passed: false, level: 'warning', message: expect.stringContaining('conflict') }]);
    }
  }
  const safe = 'set system internet-options no-source-quench\nset system internet-options tcp-drop-synfin-set';
  const duplicateBlocks = 'system { internet-options { no-source-quench; tcp-drop-synfin-set; } ' +
    'internet-options { source-quench; } }';
  expect(check(duplicateBlocks)).toMatchObject([{ passed: false, message: expect.stringContaining('conflict') }]);
  const grouped = [
    'set groups A system internet-options source-quench',
    'set groups B system internet-options no-source-quench',
    'set system internet-options tcp-drop-synfin-set',
    'set apply-groups [ A B ]',
  ].join('\n');
  expect(check(grouped)).toMatchObject([{ passed: false, message: expect.stringContaining('conflict') }]);
  expect(check(grouped + '\nset system apply-groups-except A')).toMatchObject([{ passed: true }]);
  const unused = check(safe + '\nset groups UNUSED system internet-options source-quench');
  expect(unused[0]).toMatchObject({ passed: true, loc: { startLine: 0 } });
  expect(failures(unused)).toEqual([]);
  const missing = check('system { internet-options { source-quench; no-source-quench; } }');
  expect(missing[0]?.message).toContain('tcp-drop-synfin-set not configured');
  expect(missing[0]?.message).toContain('conflict');
  expect(check(safe + '\nset system internet-options source-quench\ndeactivate system internet-options source-quench'))
    .toMatchObject([{ passed: true }]);
});

const physical = select('JUN-SNMP-001', 'JUN-MGMT-002', 'JSON-JUNOS-001', 'JSON-JUNOS-002',
  'JUN-ZONE-004', 'JUN-VPN-001', 'JUN-VPN-002', 'JUN-SEC-002', 'JUN-MGMT-005');
const groupLines = ['snmp community public authorization read-only', 'system services telnet', 'system services ssh protocol-version v1',
  'security zones security-zone untrust host-inbound-traffic system-services all', 'security ike proposal example dh-group group1',
  'security ipsec proposal p encryption-algorithm 3des-cbc', 'system radius-server 192.0.2.1 secret ' + marker, 'system services ftp'];
for (const apply of ['set apply-groups B', 'set apply-groups A', 'set apply-groups A\nset system apply-groups A']) {
  test('one finding per physical statement, even in unused or repeated groups / ' + apply, () => {
    const lines = [...groupLines.map((s) => 'set groups A ' + s), 'set groups B system host-name leaf', apply];
    const rules = new RuleSet(physical);
    const r = scan(lines.join('\n'), { vendor, rules });
    expect(failures(r.results).map((f) => f.ruleId).sort()).toEqual(physical.map((rule) => rule.id).sort());
    expect(failures(r.results).find((f) => f.ruleId === 'JUN-SEC-002')?.loc?.startLine).toBe(6);
    expect(JSON.stringify(r.results)).not.toContain(marker);
    const redacted = SecretIndex.of(r.document!).maskedLine(6);
    expect(redacted).toContain('****');
    expect(redacted).not.toContain(marker);
    lines.splice(6, 0, '# sentriflow-disable-next-line JUN-SEC-002');
    for (const run of [scan, scanInline]) {
      const suppressed = run(lines.join('\n'), { vendor, rules });
      expect(suppressed.suppressed).toMatchObject([{ result: { ruleId: 'JUN-SEC-002', loc: { startLine: 7 } } }]);
      expect(JSON.stringify([suppressed.results, suppressed.suppressed, suppressed.warnings])).not.toContain(marker);
      expect(SecretIndex.of(suppressed.document!).maskedLine(7)).toEqual(redacted);
    }
  });
}

test('inline directives use the inherited leaf source, never the application line', () => {
  const rule = new RuleSet(select('JUN-MGMT-003'));
  const command = 'set groups G system services ssh root-login allow';
  const directive = '# sentriflow-disable-next-line JUN-MGMT-003';
  for (const run of [scan, scanInline]) {
    const hit = run([directive, command, 'set apply-groups G'].join('\n'), { vendor, rules: rule });
    expect(hit.suppressed).toMatchObject([{ result: { loc: { startLine: 1 }, nodeId: 'root-login allow' } }]);
    const miss = run([command, directive, 'set apply-groups G'].join('\n'), { vendor, rules: rule });
    expect(failures(miss.results)).toMatchObject([{ loc: { startLine: 0 } }]);
  }
});

test('unresolved inheritance is visible with zero findings and no enabled rules, without mutating the parser warnings', () => {
  const engine = new RuleEngine();
  const input = 'set apply-groups ' + marker;
  const config = { vendor, engine, rules: new RuleSet([]), startLine: 32 };
  const doc = scan(input, config).document!;
  for (const out of [scan(input, config), scanInline(input, config), scanDocument(doc, config)]) {
    expect(out.results).toEqual([]);
    expect(out.warnings).toMatchObject([{ code: 'JUNOS_INHERITANCE_UNRESOLVED', lines: [32] }]);
    expect(out.warnings[0]?.message).toContain('missing-group');
    expect(out.warnings[0]?.message).toContain('display inheritance');
    expect(JSON.stringify(out.warnings)).not.toContain(marker);
    expect(engine.getWarnings()).toEqual(out.warnings);
  }
  expect(doc.warnings).toEqual([]);
  engine.run(parse(input), []);
  expect(engine.getWarnings()[0]?.lines).toEqual([0]);
  engine.run(parse('set system host-name clean'), []);
  expect(engine.getWarnings()).toEqual([]);
});

test('resolution diagnostics follow parse warnings and deduplicate repeated unresolved references', () => {
  const r = scan('set apply-groups [ A B ]\nrename system foo to bar\nset system apply-groups C', options);
  expect(r.warnings.map((w) => w.code)).toEqual(['SET_FORMAT_UNSTRUCTURED_LINES', 'JUNOS_INHERITANCE_UNRESOLVED']);
  expect(r.warnings[1]?.lines).toEqual([0, 2]);
});

test('merged source values are masked on results, remediation, checked identifiers and executor errors', () => {
  const input = ['set system host-name leaf', 'set groups G system radius-server 192.0.2.1 secret ' + marker, 'set apply-groups G'].join('\n');
  const rule: IRule = {
    id: 'TEST-READ', selector: 'system', metadata: { level: 'error', obu: 'test', owner: 'test' },
    check(node, ctx) {
      const secret = ctx.doc?.statements().find((n) => n.params[0] === 'secret')?.params[1];
      return { passed: false, ruleId: 'TEST-READ', nodeId: String(secret), level: 'error', loc: node.loc,
        message: 'value ' + secret, remediation: 'rotate ' + secret };
    },
  };
  const errors: string[] = [];
  const engine = new RuleEngine({ enableTimeoutProtection: true, executionOptions: {
    onError: (_, id, error) => errors.push(id + ' ' + String(error)),
  } });
  const r = engine.run(parse(input), [rule, { ...rule, id: 'TEST-THROW', check() { throw new Error(marker); } }]);
  expect(errors).toHaveLength(1);
  expect(r).toHaveLength(2);
  expect(JSON.stringify([r, errors])).not.toContain(marker);
  expect(r[0]?.message).toContain('****');
});

test('snippet inline and file suppressions use physical offsets for inherited lines', () => {
  const rules = new RuleSet(select('JUN-MGMT-003'));
  const input = '# sentriflow-disable-next-line JUN-MGMT-003\nset groups G system services ssh root-login allow\nset apply-groups G';
  const opts = { vendor, rules, startLine: 40 };
  for (const out of [scan(input, opts), scanInline(input, opts)]) {
    expect(out.suppressed).toMatchObject([{ result: { loc: { startLine: 41 } } }]);
  }
  const file = [{ file: 'test.cfg', ruleId: 'JUN-MGMT-003', match: 'root-login allow', line: 42, reason: 'test' }];
  const out = scan(input, { ...opts, suppressions: { inline: false, file, filePath: 'test.cfg' } });
  expect(out.suppressed).toMatchObject([{ result: { loc: { startLine: 41 } } }]);
});

test('a set export with parser and resolution warnings preserves both on the direct API', () => {
  const input = 'set apply-groups [ A B ]\nrename system foo to bar\nset system apply-groups C';
  const engine = new RuleEngine();
  const roots = parse(input);
  engine.run(roots, []);
  const first = engine.getWarnings();
  expect(first.map((w) => w.code)).toEqual(['SET_FORMAT_UNSTRUCTURED_LINES', 'JUNOS_INHERITANCE_UNRESOLVED']);
  expect(first[1]?.message).toContain('lines 1, 3');
  engine.run(ConfigDocument.of(roots), system);
  expect(engine.getWarnings()).toEqual(first);
});

test('both views run configuration anchors once and retain index reuse', () => {
  const input = 'set groups G system host-name leaf\nset apply-groups G';
  const roots = parse(input);
  const engine = new RuleEngine();
  const seen: string[] = [];
  const check: IRule = {
    id: 'TEST-ANCHOR', scope: 'config', metadata: { level: 'info', obu: 'test', owner: 'test' },
    anchor(doc) { seen.push(doc.firstStatement()?.id ?? ''); return doc.firstStatement(); },
    check(node, ctx) {
      return { ruleId: 'TEST-ANCHOR', nodeId: node.id, level: 'info', message: 'ok',
        passed: ctx.doc?.firstStatement() === node && ctx.getAst?.() === ctx.doc?.roots };
    },
  };
  const rules: IRule[] = [check, { ...check, id: 'TEST-PHYSICAL', junosView: 'physical' }];
  expect(engine.run(roots, rules).map((r) => r.passed)).toEqual([true, true]);
  expect(engine.run(roots).map((r) => r.passed)).toEqual([true, true]);
  expect(seen).toEqual(['groups', 'system', 'groups', 'system']);
  expect(engine.getIndexVersion()).toBe(1);
  expect(engine.needsReindex(rules)).toBe(false);
});

test('an inherited credential stays masked in timeout callbacks and direct execution failures', () => {
  const roots = parse('set groups G system radius-server 192.0.2.1 secret ' + marker + '\nset apply-groups G');
  const check: IRule = {
    id: 'TEST-TIMEOUT', selector: 'secret', metadata: { level: 'info', obu: 'test', owner: 'test' },
    check: (node) => ({ passed: true, ruleId: 'TEST-TIMEOUT', message: 'ok', nodeId: node.id, level: 'info', loc: node.loc }),
  };
  const ids: string[] = [];
  const engine = new RuleEngine({ enableTimeoutProtection: true,
    executionOptions: { timeoutMs: -1, onTimeout: (_, id) => ids.push(id) } });
  const result = engine.run(roots, [check]);
  expect(ids).toHaveLength(1);
  expect(ids[0]).toContain('****');
  const thrown = new RuleEngine().run(roots, [{ ...check, check(node) { throw new Error(node.params[1]); } }]);
  expect(thrown).toMatchObject([{ passed: false, loc: { startLine: 0 } }]);
  expect(JSON.stringify([result, ids, thrown])).not.toContain(marker);
});

test('configuration and selector rules mask inherited values across unrelated branches, including thrown errors', () => {
  const setInput = ['set version 23.1', 'set interfaces ge-0/0/0 disable',
    'set groups G system radius-server 192.0.2.1 secret ' + marker, 'set apply-groups G'].join('\n');
  const braceInput = ['version 23.1;', 'interfaces { ge-0/0/0 { disable; } }',
    'groups { G { system { radius-server { 192.0.2.1 { secret ' + marker + '; } } } } }', 'apply-groups G;'].join('\n');
  const rule: IRule = {
    id: 'TEST-CROSS', scope: 'config', metadata: { level: 'error', obu: 'test', owner: 'test' },
    anchor(doc) { return doc.statements().find((n) => n.id === 'interfaces'); },
    check(node, ctx) {
      const value = ctx.doc?.statements().find((n) => n.params[0] === 'secret')?.params[1];
      return Array.from({ length: 128 }, () => ({ passed: false, ruleId: 'TEST-CROSS', nodeId: String(value),
        level: 'error' as const, loc: node.loc, message: 'value ' + value, remediation: 'rotate ' + value }));
    },
  };
  const selector: IRule = {
    id: rule.id, metadata: rule.metadata, selector: 'version', check: rule.check,
  };
  for (const input of [setInput, braceInput]) {
    const roots = parse(input);
    const config = { vendor, rules: new RuleSet([rule]) };
    const scanned = scan(input, config);
    for (const out of [scanned, scanInline(input, config), scanDocument(scanned.document!, config)]) {
      expect(out.results).toHaveLength(128);
      expect(JSON.stringify(out.results).includes(marker)).toBe(false);
    }
    for (const enableTimeoutProtection of [false, true]) {
      const errors: string[] = [];
      const engine = new RuleEngine({ enableTimeoutProtection, executionOptions: {
        onError: (_, id, error) => errors.push(id + ' ' + String(error)),
      } });
      const results = engine.run(roots, [rule,
        { ...rule, id: 'TEST-THROW', check() { throw new Error(marker); } },
        { ...rule, id: 'TEST-ANCHOR', anchor() { throw new Error(marker); } },
      ]);
      const selected = engine.run(roots, [selector,
        { ...selector, id: 'TEST-THROW', check() { throw new Error(marker); } },
      ]);
      expect(selected).toHaveLength(129);
      expect(JSON.stringify(selected).includes(marker)).toBe(false);
      expect(selected[0]).toMatchObject({ message: 'value ****', nodeId: '****', remediation: 'rotate ****' });
      expect(results).toHaveLength(130);
      expect(errors).toHaveLength(enableTimeoutProtection ? 3 : 0);
      expect(JSON.stringify([results, errors]).includes(marker)).toBe(false);
      expect(results.find(r => r.ruleId === 'TEST-CROSS')).toMatchObject({
        message: 'value ****', nodeId: '****', remediation: 'rotate ****', loc: { startLine: 1 },
      });
    }
  }
});

test('effective checks collect each inherited secret once and leave ordinary values intact', () => {
  const input = ['set groups G system radius-server 192.0.2.1 secret ' + marker, 'set apply-groups G',
    ...Array.from({ length: 256 }, (_, i) => 'set interfaces ge-0/0/' + i + ' disable')].join('\n');
  const doc = scan(input, { vendor, rules: new RuleSet([]) }).document!;
  const calls = spyOn(SecretIndex.of(doc), 'pieces');
  try {
    const rule: IRule = {
      id: 'TEST-ORDINARY', selector: 'disable', metadata: { level: 'info', obu: 'test', owner: 'test' },
      check(node) {
        return { passed: false, level: 'info', ruleId: 'TEST-ORDINARY', nodeId: node.id, loc: node.loc,
          message: 'Check interface status for 192.0.2.1', remediation: 'Review system settings' };
      },
    };
    const results = new RuleEngine().run(doc, [rule]);
    expect(results).toHaveLength(256);
    expect(calls.mock.calls.filter(([node]) => node.params[0] === 'secret')).toHaveLength(1);
    expect(results.every(r => r.nodeId === 'disable' && r.message === 'Check interface status for 192.0.2.1' &&
      r.remediation === 'Review system settings')).toBe(true);
  } finally {
    calls.mockRestore();
  }
});
