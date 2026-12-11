import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const header = ' vlan batch 10 20';
const clock = ' clock timezone Example minus 08:00:00';
const firewall = ' firewall statistic system enable';
const cache = ' pki ocsp response cache number 0';

test.each(['\n', '\r\n'])('VRP recognises separated peers with a common margin (%j)', (eol) => {
  const lines = [' snmp-agent ', '#', clock, '#', ' ip route-static 0.0.0.0 0.0.0.0 192.0.2.1',
    '#', ' banner enable', '#', header, '#', firewall, '#', ' pki ocsp response cache refresh interval 0',
    cache, '#', ' undo dns proxy', '#', ' license-server domain example.org', '#', ' web-manager enable', '#'];
  const doc = parsedDocument('huawei-vrp', lines.join(eol));
  const commands = doc.topLevel().filter(node => node.type === 'command');
  expect(commands).toHaveLength(8);
  for (const node of commands) {
    expect(doc.uncertainTopLevel(node)).toBe(true);
    expect(doc.hasGlobalBoundary(node)).toBe(true);
  }
});

test.each([
  [header, '#', cache + '1', '#'],
  [header, '#', ' license-server domain ' + 'a'.repeat(64) + '.org', '#'],
  [header, '#', ' license-server domain ' + 'abc.'.repeat(64) + 'a', '#'],
  [header, ' #', firewall, '#'],
  [header, '#', firewall, ' #'],
  [header, '#', firewall],
  [header, '#', '  firewall statistic system enable', '#'],
  [' vlan batch 4095', '#', firewall, '#'],
  [' interface Ethernet1', '#', firewall, '#'],
  [header, '#', firewall + ' extra', '#'],
  [header, '#', ' description local', '#', firewall, '#'],
  [' snmp-agent', '#', clock.replace('08:', '29:'), '#'],
])('rejects incomplete VRP evidence after %s', (...lines) => {
  const doc = parsedDocument('huawei-vrp', lines.join('\n'));
  expect(doc.hasGlobalBoundary(doc.statements().at(-1)!)).toBe(false);
});

test('edited and omitted VRP peers break evidence for later statements', () => {
  const text = [header, '#', firewall, '#', cache, '#'].join('\n');
  const doc = parsedDocument('huawei-vrp', text);
  for (const edited of [true, false]) {
    const roots = structuredClone(doc.roots);
    if (!edited) { for (const root of roots) root.children = root.children.filter(node => node.id !== firewall.trim()); }
    const copy = ConfigDocument.from({ roots, vendor: doc.vendor, text: edited ? text.replace('enable', 'disable') : text });
    expect(copy.hasGlobalBoundary(copy.byFirstWord('pki')[0]!)).toBe(false);
  }
});
