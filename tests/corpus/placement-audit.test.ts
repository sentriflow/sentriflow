import { expect, test } from 'bun:test';
import { placementAudit } from '../../scripts/corpus/placement-audit';

test('placement audit counts only uncertain roots without independent evidence', () => {
  const vendor = 'cisco-ios';
  const text = 'interface Ethernet1\n shutdown\nline vty 0 4\n!\n!\nend';
  const report = placementAudit([
    { vendor, text },
    { vendor, text: 'access-list 10 deny any\n!\nipv6 access-list standard BLOCK\n  deny any\n!' },
    { vendor, text: 'hostname private-example' },
  ]);
  expect(report).toEqual({ files: 3, remaining: 1, byVendor: { 'cisco-ios': 1 } });
});

test('an empty audit cannot report zero unresolved placements', () => {
  expect(() => placementAudit([])).toThrow('No corpus files');
});
