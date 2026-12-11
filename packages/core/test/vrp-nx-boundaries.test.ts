import { expect, test } from 'bun:test';
import { parsedDocument } from './helpers/every-path';

const nx = 'cisco-nxos';
const vrp = 'huawei-vrp';
const boot = 'boot nxos bootflash:/nxos.9.2.3.bin';
const tcam = 'hardware access-list tcam region arp-ether 256 double-wide';
const prefix = ['interface Ethernet1', ' description example'];

test.each([
  [nx, 'line vty', boot],
  [nx, 'line vty', 'boot kickstart bootflash://sup-1/titanium-d1-kickstart.7.3.1.D1.0.10.bin'],
  [nx, 'vrf context management', tcam],
  [vrp, 'snmp-agent', 'portal local-server load flash:/portalpage.zip'],
])('recognizes %s scope after %s for %s without changing masking', (vendor, header, command) => {
  const doc = parsedDocument(vendor, [...prefix, header, command].join('\r\n'));
  const node = doc.statements().at(-1);
  if (!node) throw new Error('missing command');
  expect(doc.isTopLevel(node)).toBe(true);
  expect(doc.uncertainTopLevel(node)).toBe(true);
  expect(doc.hasGlobalBoundary(node)).toBe(true);
});

test.each([
  ['line vty', boot + ' extra'],
  ['line vty', 'boot nxos bootflash:/../example.bin'],
  ['line vty', 'boot nxos bootflash:/'],
  ['line vty', tcam],
  ['vrf context management', boot],
  ['vrf context management', tcam + ' extra'],
  ['vrf context management', 'hardware access-list tcam region copp 0'],
])('breaks the evidence chain after %s at %s', (header, other) => {
  const doc = parsedDocument(nx, [...prefix, header, other, boot].join('\n'));
  for (const node of doc.statements().slice(-2)) expect(doc.hasGlobalBoundary(node)).toBe(false);
});

test('retains nested SNMP evidence and leaves following commands uncertain', () => {
  const doc = parsedDocument(vrp, ['snmp-agent', ' snmp-agent local-engineid 8000000001', 'stelnet server enable'].join('\n'));
  expect(doc.firstStatement()?.children).toHaveLength(1);
  const node = doc.statements().at(-1);
  if (!node) throw new Error('missing stelnet command');
  expect(doc.hasGlobalBoundary(node)).toBe(false);
});

test.each(['\n', '\r\n'])('confirms a flat VRP engine setting closed by a separator (%j)', eol => {
  const check = (child: string, separator: string) => {
    const doc = parsedDocument(vrp, ['snmp-agent', child, separator, 'ssh user example'].join(eol));
    const last = doc.byFirstWord('ssh')[0]!;
    if (doc.hasGlobalBoundary(last)) expect(doc.uncertainTopLevel(last)).toBe(true);
    return doc.hasGlobalBoundary(last);
  };
  expect(check('snmp-agent local-engineid 8000000001', '#')).toBe(true);
  expect(check('snmp-agent local-engineid example', '#')).toBe(true);
  expect(check('snmp-agent local-engineid example', '# comment')).toBe(false);
  expect(check(' snmp-agent local-engineid example', '#')).toBe(false);
  expect(check('snmp-agent local-engineid', '#')).toBe(false);
  expect(check('snmp-agent local-engineid example extra', '#')).toBe(false);
});

test('a flat schema-placed boot command has the same boundary as a mixed layout', () => {
  const doc = parsedDocument(nx, 'line vty\n' + boot);
  const node = doc.byFirstWord('boot')[0]!;
  expect(doc.isTopLevel(node)).toBe(true);
  expect(doc.uncertainTopLevel(node)).toBe(true);
  expect(doc.hasGlobalBoundary(node)).toBe(true);
});
