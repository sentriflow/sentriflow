// packages/core/test/benchmark.timing.test.ts
//
// The performance benchmarks of benchmark.test.ts, run only by the serial
// timing job (`bun run test:timing`). The default run counts the work of the
// same runs instead.

import { describe, expect, test } from 'bun:test';
import { RuleEngine } from '../src/engine/Runner';
import { SchemaAwareParser } from '../src/parser/SchemaAwareParser';
import type { IRule, RuleResult, Context } from '../src/types/IRule';
import type { ConfigNode } from '../src/types/ConfigNode';
import { medianMs } from './helpers/timing';

// ============================================================================
// Test Data Generators
// ============================================================================

/**
 * Generate mock configuration with specified number of interface blocks.
 */
function generateMockConfig(interfaceCount: number): string {
  const lines: string[] = ['!', 'hostname TestRouter', '!'];

  for (let i = 0; i < interfaceCount; i++) {
    lines.push(`interface GigabitEthernet0/${i}`);
    lines.push(` description Link to Switch ${i}`);
    lines.push(` ip address 10.${Math.floor(i / 256)}.${i % 256}.1 255.255.255.0`);
    lines.push(` no shutdown`);
    lines.push('!');
  }

  lines.push('router ospf 1');
  lines.push(' router-id 1.1.1.1');
  for (let i = 0; i < Math.min(interfaceCount, 50); i++) {
    lines.push(` network 10.${Math.floor(i / 256)}.${i % 256}.0 0.0.0.255 area 0`);
  }
  lines.push('!');
  lines.push('end');

  return lines.join('\n');
}

/**
 * Generate mock rules with various selectors.
 */
function generateMockRules(count: number): IRule[] {
  const selectors = [
    'interface',
    'ip address',
    'description',
    'router ospf',
    'router bgp',
    'vlan',
    'access-list',
    'route-map',
    'prefix-list',
    'ip route',
  ];

  const rules: IRule[] = [];

  for (let i = 0; i < count; i++) {
    const selector = selectors[i % selectors.length];
    const rule: IRule = {
      id: `TEST-${String(i).padStart(4, '0')}`,
      selector,
      metadata: {
        level: i % 3 === 0 ? 'error' : i % 3 === 1 ? 'warning' : 'info',
        obu: 'benchmark',
        owner: 'test',
      },
      check: (node: ConfigNode, ctx: Context): RuleResult => {
        // Simple check that does minimal work
        return {
          passed: node.children.length > 0,
          message: `Rule ${i} checked`,
          ruleId: `TEST-${String(i).padStart(4, '0')}`,
          nodeId: node.id,
          level: 'info',
          loc: node.loc,
        };
      },
    };
    rules.push(rule);
  }

  return rules;
}

describe('Performance Benchmarks', () => {
  const parser = new SchemaAwareParser();

  // Test configurations
  const configs = {
    small: generateMockConfig(20), // ~100 lines
    medium: generateMockConfig(100), // ~500 lines
    large: generateMockConfig(400), // ~2000 lines
  };

  // Test rule sets
  const ruleSets = {
    few: generateMockRules(10),
    moderate: generateMockRules(100),
    many: generateMockRules(500),
  };

  for (const [configSize, config] of Object.entries(configs)) {
    for (const [ruleCount, rules] of Object.entries(ruleSets)) {
      test(`${configSize} config + ${ruleCount} rules - should complete efficiently`, () => {
        const nodes = parser.parse(config);

        const engine = new RuleEngine();
        const start = performance.now();
        engine.buildIndex(rules); // Build once
        for (let i = 0; i < 10; i++) {
          engine.run(nodes); // Run with cached index
        }
        const elapsed = (performance.now() - start) / 10;

        console.log(`[${configSize}/${ruleCount}] OptimizedEngine: ${elapsed.toFixed(2)}ms`);

        // Should be reasonably fast
        expect(elapsed).toBeLessThan(200);
      });
    }
  }

  test('large config + many rules should complete under 100ms', () => {
    const config = generateMockConfig(400); // ~2000 lines
    const rules = generateMockRules(500);
    const nodes = parser.parse(config);

    const engine = new RuleEngine();
    engine.buildIndex(rules);

    // Median of 11 runs after a warm-up run, so one descheduled run cannot fail the limit
    const elapsed = medianMs(() => engine.run(nodes), 11);

    console.log(`Large config + 500 rules: ${elapsed.toFixed(2)}ms`);

    // Should complete under 100ms for real-time linting
    expect(elapsed).toBeLessThan(100);
  });

  test('index build time should be reasonable', () => {
    const rules = generateMockRules(500);

    const engine = new RuleEngine();

    const start = performance.now();
    engine.buildIndex(rules);
    const elapsed = performance.now() - start;

    console.log(`Index build time (500 rules): ${elapsed.toFixed(2)}ms`);

    // Index build should be fast (under 10ms)
    expect(elapsed).toBeLessThan(10);
  });
});
