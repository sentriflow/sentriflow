import { expect, test } from 'bun:test';
import { ConfigDocument } from '../src';
import { parsedDocument } from './helpers/every-path';

const server = ['   server', '      local-interface Ethernet1', '      ssl profile test'];
const client = ['   client', '      server-profile remote', '         ip address 192.0.2.1', '         ssl profile test'];
const fixture = (body: string[]) => ['interface Ethernet1', '   shutdown', 'router traffic-engineering', '!', 'stun', ...body, '!', 'end'].join('\n');

for (const body of [server, client]) {
  test('EOS confirms only a complete STUN ' + body[0]?.trim() + ' block after traffic engineering', () => {
    const text = fixture(body);
    const doc = parsedDocument('arista-eos', text);
    const stun = doc.byFirstWord('stun')[0]!;
    expect(doc.uncertainTopLevel(stun)).toBe(true);
    expect(doc.hasGlobalBoundary(stun)).toBe(true);
    expect(doc.hasGlobalBoundary(doc.byFirstWord('end')[0]!)).toBe(false);
    const roots = structuredClone(doc.roots);
    const clipped = ConfigDocument.from({ roots, vendor: doc.vendor, text });
    const copy = clipped.byFirstWord('stun')[0]!;
    copy.children[0]!.children.pop();
    expect(clipped.hasGlobalBoundary(copy)).toBe(false);
    for (const stale of ['traffic-engineering', 'ssl profile', '!', 'stun']) {
      expect(ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: text.replace(stale, 'other') })
        .hasGlobalBoundary(stun)).toBe(false);
    }
    for (const invalid of [body.slice(0, -1), body.map(line => line.trim()), [...body, '      extra']]) {
      const copy = parsedDocument('arista-eos', fixture(invalid));
      expect(copy.hasGlobalBoundary(copy.byFirstWord('stun')[0]!)).toBe(false);
    }
  });
}
