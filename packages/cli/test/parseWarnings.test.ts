// packages/cli/test/parseWarnings.test.ts
// Tests for parser warning output (set-format configurations)

import { describe, expect, test } from 'bun:test';
import { SchemaAwareParser, getVendor } from '@sentriflow/core';
import { formatParseWarnings } from '../src/parseWarnings';

describe('formatParseWarnings', () => {
  test('reports set-format lines that could not be structured', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    parser.parse(
      ['set system host-name R1', 'deactivate system services telnet', 'set system services ssh'].join('\n')
    );

    expect(formatParseWarnings(parser.getWarnings(), 'router.conf')).toEqual([
      'Warning: router.conf: set-format detected; 1 line(s) could not be structured ' +
        'and were not evaluated as configuration hierarchy (line 2)',
    ]);
  });

  test('prints nothing for a fully structured configuration', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('juniper-junos') });
    parser.parse('set system host-name R1\nset system services ssh');
    expect(formatParseWarnings(parser.getWarnings(), '<stdin>')).toEqual([]);
  });

  test('reports NVUE startup.yaml read as Cumulus Linux as unsupported', () => {
    const parser = new SchemaAwareParser({ vendor: getVendor('cumulus-linux') });
    parser.parse('- set:\n    system:\n      hostname: leaf01\n');
    expect(formatParseWarnings(parser.getWarnings(), 'startup.yaml')).toEqual([
      'Warning: startup.yaml: this file looks like NVUE startup.yaml, which is not supported: ' +
        'export the configuration with "nv config show -o commands" and scan that output',
    ]);
  });
});
