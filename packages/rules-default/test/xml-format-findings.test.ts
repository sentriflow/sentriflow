// packages/rules-default/test/xml-format-findings.test.ts
//
// Findings-level check for PAN-OS XML configurations (gecko#48): the XML
// export and the brace display of one configuration must produce the same
// rule findings, and the findings must point at lines of the XML.

import { describe, test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';
import {
  SchemaAwareParser,
  RuleEngine,
  detectVendor,
  detectVendorWithConfidence,
  getVendor,
} from '@sentriflow/core';
import type { RuleResult } from '@sentriflow/core';
import { getRulesByVendor } from '../src';
import { PALOALTO_PANOS_XML_FIXTURE_PAIRS } from '../../core/test/helpers/fixture-pairs';

const CORE = join(__dirname, '../../core');

function scan(text: string, vendorId: string): RuleResult[] {
  const vendor = getVendor(vendorId);
  const ast = new SchemaAwareParser({ vendor }).parse(text);
  return new RuleEngine().run(ast, getRulesByVendor(vendorId));
}

/** Findings without locations (line numbers legitimately differ between formats). */
function summarize(results: RuleResult[]): string[] {
  return results
    .map((r) => `${r.ruleId} ${r.passed ? 'PASS' : 'FAIL'} ${r.level} [${r.nodeId}] ${r.message}`)
    .sort();
}

describe('PAN-OS XML findings equal brace-format findings', () => {
  for (const pair of PALOALTO_PANOS_XML_FIXTURE_PAIRS) {
    test(`${pair.name}: same findings for brace and XML format`, () => {
      const braceText = readFileSync(join(CORE, pair.bracePath), 'utf-8');
      const xmlText = readFileSync(join(CORE, pair.xmlPath), 'utf-8');

      // Auto-detection picks PAN-OS for the XML export, with confidence
      expect(detectVendor(xmlText).id).toBe(pair.vendor);
      expect(detectVendorWithConfidence(xmlText).confidence).toBe('high');

      const braceFindings = scan(braceText, pair.vendor);
      const xmlFindings = scan(xmlText, pair.vendor);

      expect(xmlFindings.length).toBeGreaterThan(0);
      expect(summarize(xmlFindings)).toEqual(summarize(braceFindings));

      // Every finding points at an element of the XML
      const xmlLines = xmlText.split('\n');
      for (const finding of xmlFindings) {
        const line = finding.loc ? xmlLines[finding.loc.startLine] : undefined;
        expect(line?.trimStart().startsWith('<')).toBe(true);
      }
    });
  }
});

describe('PAN-OS XML input is evaluated by vendor rules', () => {
  test('an any-any allow rule in a running-config.xml is reported at its <entry> line', () => {
    const config = [
      '<?xml version="1.0"?>',
      '<config version="11.1.0" urldb="paloaltonetworks">',
      '  <devices>',
      '    <entry name="localhost.localdomain">',
      '      <vsys>',
      '        <entry name="vsys1">',
      '          <rulebase>',
      '            <security>',
      '              <rules>',
      '                <entry name="any-any" uuid="2d0c6f9e-1b7a-4c33-9b6e-0f5e8a1d2c3b">',
      '                  <from><member>any</member></from>',
      '                  <to><member>any</member></to>',
      '                  <source><member>any</member></source>',
      '                  <destination><member>any</member></destination>',
      '                  <application><member>any</member></application>',
      '                  <service><member>any</member></service>',
      '                  <action>allow</action>',
      '                </entry>',
      '              </rules>',
      '            </security>',
      '          </rulebase>',
      '        </entry>',
      '      </vsys>',
      '    </entry>',
      '  </devices>',
      '</config>',
    ].join('\n');

    const failures = scan(config, 'paloalto-panos').filter(
      (r) => !r.passed && r.ruleId.startsWith('PAN-SEC-')
    );
    expect(failures.length).toBeGreaterThan(0);
    for (const failure of failures) {
      expect(failure.nodeId).toBe('any-any');
      expect(failure.loc?.startLine).toBe(9);
    }
  });
});
