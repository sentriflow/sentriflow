import { expect, test } from 'bun:test';
import { parsedDocument } from './helpers/every-path';

const nx = 'cisco-nxos';
const vrf = 'vrf context management';
const globals = ['logging level sysmgr 5', 'nxapi ssl ciphers weak', 'nxapi ssl protocols TLSv1'];

test.each(['\n', '\r\n'])('NX-OS confirms complete global forms after a management VRF (%j)', eol => {
  const doc = parsedDocument(nx, [vrf, ...globals].join(eol));
  const nodes = doc.topLevel().slice(1);
  expect(nodes.map(node => node.id)).toEqual(globals);
  expect(nodes.map(node => doc.uncertainTopLevel(node))).toEqual([true, true, true]);
  expect(nodes.map(node => doc.hasGlobalBoundary(node))).toEqual([true, true, true]);
});

test.each([
  'logging level sysmgr 8', 'logging level sysmgr', 'logging level unknown 5',
  'nxapi ssl ciphers', 'nxapi ssl protocols TLSv1 extra', 'ip route 192.0.2.0/24 192.0.2.1',
])('NX-OS stops management VRF evidence at %s', invalid => {
  const doc = parsedDocument(nx, [vrf, invalid, ...globals].join('\n'));
  expect(doc.topLevel().slice(-3).map(node => doc.hasGlobalBoundary(node))).toEqual([false, false, false]);
});

test.each(['vrf RED', 'vrf context RED', vrf + '\n  ip route 192.0.2.0/24 192.0.2.1'])(
  'NX-OS leaves other VRF contexts uncertain after %s', header => {
    const doc = parsedDocument(nx, [header, ...globals].join('\n'));
    expect(doc.byFirstWord('nxapi').map(node => doc.hasGlobalBoundary(node))).toEqual([false, false]);
  },
);

test('an IP SLA operation VRF cannot certify its settings or the following schedule', () => {
  const doc = parsedDocument(nx, [
    'ip sla 1', '  icmp-echo 192.0.2.1', '    vrf management', '    frequency 30', '    timeout 1000',
    'ip sla schedule 1 life forever start-time now', 'nxapi ssl ciphers weak',
  ].join('\n'));
  expect(doc.byFirstWord('vrf')[0]?.blockDepth).toBe(1);
  for (const node of doc.topLevel().slice(-4)) {
    expect(doc.uncertainTopLevel(node)).toBe(true);
    expect(doc.hasGlobalBoundary(node)).toBe(false);
  }
});
