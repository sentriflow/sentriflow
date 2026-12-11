import { ConfigDocument, SecretIndex } from '../src';
import { expect, test } from 'bun:test';
import { coreOutputs, expectHiddenEverywhere, parsedDocument } from './helpers/every-path';

const vendor = 'aruba-aosswitch';
const plain = [
  'vlan 10', '   name "office"', '   exit',
  'aaa port-access supplicant 1 identity "uplink" secret "MarkerQ7v2m9x"',
  'key-chain "routing"', '   key 1', '      key-string "ExampleRouting"',
  '      exit', '   exit', 'interface 22', '   enable',
].join('\n');
const encrypted = plain.replace(' secret ', ' encrypted-secret ').replace('key-string', 'encrypted-key');

test.each([plain, encrypted])('only the complete AOS-Switch key-chain gains rule evidence in %s', text => {
  const doc = parsedDocument(vendor, text);
  const chain = doc.byFirstWord('key-chain')[0]!;
  expect(doc.uncertainTopLevel(chain)).toBe(true);
  expect(doc.hasGlobalBoundary(chain)).toBe(true);
  for (const node of [...doc.byFirstWord('key'), ...doc.byFirstWord('exit'), chain.children[0]!.children[0]!]) {
    expect(doc.hasGlobalBoundary(node)).toBe(false);
  }
  expectHiddenEverywhere(vendor, text, ['MarkerQ7v2m9x', 'ExampleRouting']);
});

test.each([
  plain.replace('      exit\n', ''), plain.replace('      exit', '   exit'),
  plain.replace('   exit\ninterface', '   other\ninterface'),
  plain.replace('key 1', 'key 0'), plain.replace('key-string', 'other'),
  plain.replace('MarkerQ7v2m9x"', 'MarkerQ7v2m9x" extra'),
])('incomplete key-chain sequence stays uncertain in %s', text => {
  const doc = parsedDocument(vendor, text);
  expect(doc.hasGlobalBoundary(doc.byFirstWord('key-chain')[0]!)).toBe(false);
});

test('stale or clipped key-chain evidence cannot establish a global peer', () => {
  const doc = parsedDocument(vendor, plain);
  const chain = doc.byFirstWord('key-chain')[0]!;
  const aaa = doc.byFirstWord('aaa')[0]!;
  const clipped = ConfigDocument.from({ roots: doc.topLevel().filter(node => node !== aaa), vendor: doc.vendor, text: plain });
  const stale = ConfigDocument.from({ roots: [...doc.roots], vendor: doc.vendor, text: plain.replace('ExampleRouting', 'OtherRouting') });
  expect(clipped.hasGlobalBoundary(chain)).toBe(false);
  expect(stale.hasGlobalBoundary(chain)).toBe(false);
  expect(SecretIndex.of(clipped).maskedLine(aaa.loc.startLine)).not.toContain('MarkerQ7v2m9x');
});

test.each(['Secret', 'password', 'key', '0', '6', 'AB'])('quoted Switch credentials mask %s in each slot', value => {
  for (const prefix of ['key-string', 'encrypted-key', 'aaa port-access supplicant 1 identity "uplink" secret',
    'aaa port-access supplicant 1 identity "uplink" encrypted-secret']) {
    const line = prefix + ' "' + value + '"';
    for (const output of Object.values(coreOutputs(vendor, line))) {
      expect(output).not.toContain('"' + value + '"');
    }
  }
});

test.each(['', '!\n', '\n'])('a clipped outer exit cannot close a chain across %j', gap => {
  const text = plain.replace('interface 22\n   enable', gap + '      unknown');
  const doc = parsedDocument(vendor, text);
  const exit = doc.topLevel().at(-1)!;
  expect(exit.children).toHaveLength(1);
  const roots = doc.topLevel().map(n => n === exit ? { ...n, children: [] } : n);
  const clipped = ConfigDocument.from({ roots, vendor: doc.vendor, text });
  expect(clipped.hasGlobalBoundary(clipped.byFirstWord('key-chain')[0]!)).toBe(false);
});

test('offsets from another source cannot certify a key chain', () => {
  const doc = parsedDocument(vendor, plain);
  const stale = ConfigDocument.from({ roots: [...doc.roots], text: plain, vendor: doc.vendor, startLine: 77 });
  expect(stale.hasGlobalBoundary(doc.byFirstWord('key-chain')[0]!)).toBe(false);
});
