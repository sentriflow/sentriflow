import { expect, test } from 'bun:test';
import { Script } from 'node:vm';
import { junosPermissionNames, normalizePolicyRows, type ConsistencyDimension, type ConsistencyVendor } from '@sentriflow/core';
import { fieldsScript } from '../src/consistency/editorFields';

// Run the actual webview codec and send its output through the extension's host validator.
const { encodePolicyRow, decodePolicyRow, accessForm, blankAccessRow, choiceScope, fieldError } = new Script(
  fieldsScript + '\n({encodePolicyRow, decodePolicyRow, accessForm, blankAccessRow, choiceScope, fieldError})',
).runInNewContext({ byId: () => ({ addEventListener() {} }) });

const authentication = 'aaaAuthentication';
const authorization = 'aaaAuthorization';
const snmp = 'snmpSecurity';
const platforms = ['cisco-ios', 'cisco-nxos', 'arista-eos', 'juniper-junos', 'fortinet-fortigate', 'mikrotik-routeros'] as const;

const lists: [ConsistencyVendor, ConsistencyDimension, string[]][] = [
  ['cisco-ios', authentication, ['login Console group GroupA group radius local-case', 'enable default enable line none']],
  ['cisco-ios', authorization, ['commands 0 default local', 'commands 15 Admin group tacacs+ if-authenticated', 'config-commands disabled']],
  ['cisco-nxos', authentication, ['login console group Login group Login local', 'login default group radius']],
  ['cisco-nxos', authorization, ['commands console group Ops', 'config-commands default local-case', 'exec default none']],
  ['arista-eos', authentication, ['login default group GroupName local', 'enable console group TACACS']],
  ['arista-eos', authorization, ['commands all default group Ops', 'commands 15 console local', 'commands default if-authenticated', 'commands 16 local']],
  ['juniper-junos', authentication, ['login tacacs+ radius local']],
  ['juniper-junos', authorization, ['login-class Support permissions configure view', 'login-class Admin permissions all', 'commands tacacs+ disabled']],
];

test.each(lists)('%s %s preserves scope, case, order and repeated methods', (vendor, dimension, values) => {
  const rows = values.map(value => encodePolicyRow(decodePolicyRow(value, dimension, vendor), dimension, vendor));
  expect(rows).toEqual(values);
  expect(normalizePolicyRows(vendor, dimension, rows)).toEqual([...values].sort());
});

test.each(platforms)('%s starts each access setting incomplete until a choice is made', vendor => {
  for (const dimension of [authentication, authorization, snmp] as const) {
    const blank = blankAccessRow(accessForm(dimension, vendor));
    const encoded = encodePolicyRow(blank, dimension, vendor);
    expect(() => normalizePolicyRows(vendor, dimension, [encoded])).toThrow();
  }
});

const profiles: [ConsistencyVendor, ConsistencyDimension, number][] = [
  ['cisco-ios', snmp, 14], ['cisco-nxos', snmp, 16], ['arista-eos', snmp, 14],
  ['juniper-junos', snmp, 6], ['fortinet-fortigate', snmp, 8], ['mikrotik-routeros', snmp, 8],
  ['fortinet-fortigate', authentication, 2], ['fortinet-fortigate', authorization, 2],
  ['mikrotik-routeros', authentication, 2], ['mikrotik-routeros', authorization, 5],
];
test.each(profiles)('%s %s offers only distinct recognized settings', (vendor, dimension, count) => {
  const choices: [string, string][] = accessForm(dimension, vendor).choices;
  expect(new Set(choices.map(([value]) => value)).size).toBe(count);
  expect(new Set(choices.map(([, label]) => label)).size).toBe(count);
  for (const [value] of choices) {
    const row = decodePolicyRow(value, dimension, vendor);
    expect(row).toEqual({ scope: value });
    expect(normalizePolicyRows(vendor, dimension, [encodePolicyRow(row, dimension, vendor)])).toEqual([value]);
  }
});

test('exclusive choices block conflicting duplicates and allow different profiles', () => {
  expect(choiceScope('agent enabled')).toBe(choiceScope('agent disabled'));
  expect(choiceScope('traps v1')).toBe(choiceScope('traps v3'));
  expect(choiceScope('radius default group full')).toBe(choiceScope('radius default group read'));
  expect(choiceScope('community v3 authNoPriv')).not.toBe(choiceScope('community v3 authPriv'));
  expect(choiceScope('login remote')).not.toBe(choiceScope('login local'));
});

test('switching imported single-option settings back to list settings requires fresh choices', () => {
  const toggle = decodePolicyRow('config-commands enabled', authorization, 'cisco-ios');
  toggle.scope = 'exec';
  expect(encodePolicyRow(toggle, authorization, 'cisco-ios')).toBe('exec default ?');
  const junos = decodePolicyRow('commands tacacs+ disabled', authorization, 'juniper-junos');
  junos.scope = 'login-class';
  expect(encodePolicyRow(junos, authorization, 'juniper-junos')).toBe('login-class ? permissions ?');
});

test('Junos uses the core permission catalog and sorts the set without reordering the visible fields', () => {
  const row = { scope: 'login-class', name: 'Tech', permissions: ['view', 'configure'] };
  expect(encodePolicyRow(row, authorization, 'juniper-junos')).toBe('login-class Tech permissions configure view');
  expect(row.permissions).toEqual(['view', 'configure']);
  for (const permission of junosPermissionNames) {
    const value = encodePolicyRow({ ...row, permissions: [permission] }, authorization, 'juniper-junos');
    expect(normalizePolicyRows('juniper-junos', authorization, [value])).toEqual(['login-class Tech permissions ' + permission]);
  }
});

test('names cannot append extra methods, expose pasted commands or shift EOS list boundaries', () => {
  for (const row of [
    { scope: 'exec', list: 'default group Private', methods: ['local'] },
    { scope: 'exec', list: 'default', methods: ['group Private key 7'] },
    { scope: 'exec', list: 'default', methods: ['group '] },
    { scope: 'commands', list: 'all', methods: ['local', 'none'] },
    { scope: 'commands', list: '15', methods: ['local', 'none'] },
  ]) {
    const value = encodePolicyRow(row, authorization, 'arista-eos');
    expect(value).not.toContain('Private');
    expect(() => normalizePolicyRows('arista-eos', authorization, [value])).toThrow();
  }
});

test('missing method feedback follows the reported row and clears after correction', () => {
  const control = (key: string, value: string, missing: string) => {
    const attributes = new Map<string, string>();
    return { value, dataset: { control: key, missing }, attributes,
      setAttribute: attributes.set.bind(attributes), removeAttribute: attributes.delete.bind(attributes) };
  };
  const other = control('0/list', '', 'Enter a list name.');
  const scope = control('1/scope', 'login', 'Choose a scope.');
  const method = control('1/method2', '', 'Choose Method 3 or remove it.');
  const fields = [other, scope, method];
  const host = {
    querySelector: () => fields.find(field => field.attributes.has('aria-invalid')),
    querySelectorAll: (selector: string) => selector === '[required]' ? fields : [{}, {}],
  };
  const message = 'Check row 2 for invalid or incomplete settings.';
  expect(fieldError(host, message)).toBe('Row 2. Choose Method 3 or remove it.');
  expect(method.attributes.get('aria-invalid')).toBe('true');
  expect(other.attributes.size + scope.attributes.size).toBe(0);
  method.value = 'local';
  expect(fieldError(host, undefined)).toBe('');
  expect(method.attributes.size).toBe(0);
  const conflict = 'Row 2 conflicts with another requirement for this scope.';
  expect(fieldError(host, conflict)).toBe(conflict);
});
