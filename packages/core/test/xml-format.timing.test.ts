// packages/core/test/xml-format.timing.test.ts
//
// Time checks of xml-format.test.ts, run only by the serial timing job
// (`bun run test:timing`): four times the input within ten times the time,
// no absolute limit.

import { describe, expect, it } from 'bun:test';
import { SchemaAwareParser, getVendor } from '../src';
import { scalingRatio } from './helpers/timing';

const parse = (text: string) => () => new SchemaAwareParser({ vendor: getVendor('paloalto-panos') }).parse(text);

/** Ratio of the time to read `make(4 * n)` over the time to read `make(n)`, under 10. */
function expectLinear(make: (n: number) => string, n: number): void {
  const { small, big, ratio } = scalingRatio(parse(make(n)), parse(make(4 * n)));
  expect(ratio, `1x=${small.toFixed(1)}ms 4x=${big.toFixed(1)}ms`).toBeLessThan(10);
}

describe('PAN-OS XML: parser safety', () => {
  it('parses a large export quickly', () => {
    expectLinear((n) => {
      const rules = Array.from(
        { length: n },
        (_, i) =>
          `<entry name="r${i}"><from><member>trust</member></from><to><member>untrust</member></to>` +
          `<application><member>ssl</member><member>web-browsing</member></application><action>allow</action></entry>`
      ).join('\n');
      return `<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><rulebase><security><rules>\n${rules}\n</rules></security></rulebase></entry></vsys></entry></devices></config>`;
    }, 1250);
  }, 60_000);
});

describe('PAN-OS XML: hostile input is read in linear time', () => {
  // Each input took seconds or minutes when some step of the reader was
  // quadratic in its length; linear reading takes a few milliseconds.
  it('a run of `<` characters', () => {
    expectLinear((n) => '<config>' + '<'.repeat(n), 50_000);
  }, 60_000);

  it('end tags that match no open element, over a deep stack', () => {
    expectLinear((n) => '<config>' + '<a>'.repeat(n) + '</x>'.repeat(n), 12_500);
  }, 60_000);

  it('a long whitespace run in a value', () => {
    expectLinear((n) => '<config><a>' + ' '.repeat(n) + 'x</a></config>', 50_000);
  }, 60_000);
});
