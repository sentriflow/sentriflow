import { expect, test } from 'bun:test';
import { jsonLdString } from '../src/lib/html';

test('jsonLdString cannot close a script element and round-trips', () => {
  const v = { a: '</script><b>', n: [1, '<!--'] };
  const out = jsonLdString(v);
  expect(out).not.toContain('</script');
  expect(out).not.toContain('<');
  expect(JSON.parse(out)).toEqual(v);
});
