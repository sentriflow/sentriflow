import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const nx = 'cisco-nxos';
const sla = [
  'ip sla 1', '  icmp-echo 192.0.2.1 source-interface Ethernet1/1', '  vrf BLUE',
  '  threshold 100', '  timeout 1000', '  frequency 30',
  'ip sla schedule 1 life forever start-time now', 'ip sla reaction-trigger 1 2',
  'ip sla reaction-configuration 1 react connectionLoss threshold-type consecutive 3 action-type triggerOnly',
  'ip sla reaction-configuration 1 react rtt action-type trapAndTrigger threshold-type xOfy 2 3 threshold-value 100',
  'ip sla logging traps',
];
const mst = [
  'spanning-tree mode mst', 'spanning-tree mst configuration', 'spanning-tree pathcost method long',
  'spanning-tree port type edge bpduguard default', 'spanning-tree port type edge default',
];
function evidence(lines: string[], eol = '\n') {
  const doc = parsedDocument(nx, lines.join(eol));
  return doc.topLevel().filter(node => doc.uncertainTopLevel(node)).map(node => doc.hasGlobalBoundary(node));
}

test.each(['\n', '\r\n'])('NX-OS confirms dedented peers only through the last complete SLA reaction (%j)', eol => {
  expect(evidence(sla, eol)).toEqual([false, false, false, true, true, true, false, false]);
  expect(evidence(mst, eol)).toEqual([true, true]);
  expect(evidence(['interface Ethernet1/1', '  no switchport', 'route-map EDGE permit 10', '', 'ip route 192.0.2.0/24 null0'], eol)).toEqual([true]);
});

test.each(['  frequency', '    frequency 30', '  frequency 30\n  unknown'])('broken SLA body at %s', replacement => {
  expect(evidence([...sla.slice(0, 5), replacement, ...sla.slice(6)]).includes(true)).toBe(false);
});

test.each(['  instance 1 vlan 2', 'spanning-tree pathcost method', 'spanning-tree pathcost method long extra'])(
  'MST body or incomplete pathcost cannot certify defaults after %s', child => {
    expect(evidence([...mst.slice(0, 2), child, ...mst.slice(3)]).includes(true)).toBe(false);
  },
);

test.each(['ip route 192.0.2.0/33 null0', 'ip route 999.1.1.1/24 null0', 'ip route 192.0.2.0/24 null0 tag'])(
  'incomplete or invalid discard route %s', route => {
    expect(evidence(['interface Ethernet1/1', '  no switchport', 'route-map EDGE permit 10', route])).toEqual([false]);
  },
);

test.each([{ lines: sla, at: 4 }, { lines: mst, at: 2 }])('source and tree must agree at line $at', ({ lines, at }) => {
  const text = lines.join('\n');
  const doc = parsedDocument(nx, text);
  const clipped = doc.roots.map(node => ({
    ...node, children: node.children.filter(child => child.loc.startLine !== at + 1),
  })).filter(node => node.loc.startLine !== at + 1);
  for (const input of [
    { roots: [...doc.roots] },
    { roots: clipped, text },
    { roots: [...doc.roots], text: lines.map((line, i) => i === at ? 'unknown' : line).join('\n') },
  ]) {
    const copy = ConfigDocument.from({ ...input, vendor: doc.vendor });
    expect(copy.topLevel().filter(node => node.loc.startLine > at + 1).some(node => copy.hasGlobalBoundary(node))).toBe(false);
  }
});

test.each(['unknown', 'icmp-echo', 'icmp-echo 192.0.2.999 source-interface Ethernet1/1'])(
  'incomplete SLA operation %s cannot establish global scope', operation => {
    expect(evidence([sla[0]!, '  ' + operation, ...sla.slice(2)])).not.toContain(true);
  },
);

test.each([6, 7, 8])('a clipped SLA peer at %i cannot establish scope', at => {
  const text = [...sla.slice(0, at + 1), '  unknown'].join('\n');
  const doc = parsedDocument(nx, text);
  const peer = doc.topLevel().at(-1)!;
  expect(peer.children).toHaveLength(1);
  const copy = { ...peer, children: [] };
  const roots = doc.topLevel().map(n => n === peer ? copy : n);
  expect(ConfigDocument.from({ roots, vendor: doc.vendor, text }).hasGlobalBoundary(copy)).toBe(false);
});

test('competing probe definitions do not establish the scope of the schedule', () => {
  expect(evidence([sla[0]!, sla[1]!, ...sla.slice(1)])).not.toContain(true);
});
