// packages/rules-default/test/huawei-respaced.test.ts
// Huawei VRP rules read a statement written with two spaces or a tab between
// its words as they read it written with one space: every Huawei rule
// example, respaced, gives the results it gives as written.

import { describe, expect, test } from 'bun:test';
import type { IRule, RuleResult } from '@sentriflow/core';
import { RULE_EXAMPLES, parseExample, runExample } from '../examples';
import { allHuaweiRules, SysnameRequired } from '../src/huawei/vrp-rules';
import { RuleEngine } from '@sentriflow/core';

type Mode = 'double' | 'tab' | 'mixed';

/**
 * `text` with each single space between two words of a line, outside quoted
 * strings and after the indentation, replaced by two spaces (`double`), a tab
 * (`tab`), or the two in turn (`mixed`), as scripts/corpus/respace.ts does.
 */
const respace = (text: string, mode: Mode): string => {
  let turn = 0;
  const sep = (): string => (mode === 'double' ? '  ' : mode === 'tab' ? '\t' : turn++ % 2 === 0 ? '  ' : '\t');
  const isSpace = (c: string | undefined): boolean => c !== undefined && /\s/.test(c);
  return text
    .split('\n')
    .map((line) => {
      let i = 0;
      while (i < line.length && isSpace(line[i])) i++;
      let out = line.slice(0, i);
      let quote = '';
      for (; i < line.length; i++) {
        const c = line[i] ?? '';
        if (quote) {
          out += c;
          if (c === quote) quote = '';
        } else if (c === '"' || c === "'") {
          quote = c;
          out += c;
        } else if (c === ' ' && !isSpace(line[i - 1]) && !isSpace(line[i + 1]) && i + 1 < line.length) {
          out += sep();
        } else {
          out += c;
        }
      }
      return out;
    })
    .join('\n');
};

/**
 * Everything a result says: the rule, whether it passed, its level, its
 * lines, its node id and its message, compared as they are (the node id and
 * the message are built from the statement, so they read the same respaced).
 */
const said = (results: RuleResult[]): string[] =>
  results.map((r) =>
    JSON.stringify([r.ruleId, r.passed, r.level, r.loc?.startLine, r.loc?.endLine, r.nodeId, r.message])
  );

const huaweiExamples = Object.entries(RULE_EXAMPLES).filter(([, ex]) => ex.vendor === 'huawei');
const ruleById = new Map<string, IRule>(allHuaweiRules.map((r) => [r.id, r]));

describe('Huawei rule examples, respaced', () => {
  test('every Huawei example names a Huawei VRP rule', () => {
    expect(huaweiExamples.length).toBeGreaterThan(30);
    expect(huaweiExamples.map(([id]) => id).filter((id) => !ruleById.has(id))).toEqual([]);
  });

  for (const [id, ex] of huaweiExamples) {
    for (const kind of ['fail', 'pass'] as const) {
      for (const mode of ['double', 'tab', 'mixed'] as const) {
        test(`${id} ${kind} example, ${mode}`, () => {
          const rule = ruleById.get(id);
          if (!rule) throw new Error(`no rule ${id}`);
          const asWritten = said(runExample(rule, 'huawei', ex[kind]));
          expect(asWritten.length).toBeGreaterThan(0);
          expect(said(runExample(rule, 'huawei', respace(ex[kind], mode)))).toEqual(asWritten);
        });
      }
    }
  }
});

/** Results of every Huawei VRP rule on `text`. */
const runAll = (text: string): string[] => said(new RuleEngine().run(parseExample('huawei', text), allHuaweiRules));

describe('statements whose text and rawText differ by more than spacing', () => {
  const config = (header: string): string => `sysname R1
#
${header}
#
interface GigabitEthernet0/0/1
 port link-type access
 undo shutdown
#
user-interface vty 0 4
 authentication-mode aaa
 protocol inbound ssh
#
`;

  test('a quoted login banner with two spaces gives the findings of the banner with one', () => {
    const one = runAll(config('header login information "Authorized access only"'));
    expect(one.some((r) => r.startsWith('["HUAWEI-SYS-005",true'))).toBe(true);
    expect(runAll(config('header login information "Authorized  access  only"'))).toEqual(one);
    expect(runAll(config('header login information "Authorized\taccess only"'))).toEqual(one);
  });

  test('a banner whose quoted text runs over two lines gives the findings of the one-space text', () => {
    const one = runAll(config('header login information "Authorized access\n only for staff"'));
    expect(runAll(config('header login information "Authorized  access\n only  for  staff"'))).toEqual(one);
  });

  test('a line holding U+0001 gives the findings of the line without it', () => {
    const clean = runAll(config('header login information "Authorized access only"'));
    const controlled = runAll(
      config('header login information "Authorized access only"')
        .replace('port link-type access', 'port link-type acc\u0001ess')
        .replace('undo shutdown', 'undo\u0001 shutdown')
        .replace('protocol inbound ssh', 'protocol inbound ss\u0001h')
    );
    expect(controlled).toEqual(clean);
    // Not vacuous: the three lines decide HUAWEI-IF-002, HUAWEI-IF-004 and HUAWEI-VTY-002 (lines count from 0)
    expect(clean.filter((r) => /^\["HUAWEI-(IF-002|IF-004|VTY-002)"/.test(r)).map((r) => JSON.parse(r).slice(0, 4))).toEqual([
      ['HUAWEI-IF-002', false, 'warning', 4],
      ['HUAWEI-IF-004', false, 'info', 4],
      ['HUAWEI-VTY-002', true, 'info', 8],
    ]);
  });
});

describe('HUAWEI-SYS-001 names an indented sysname by its statement', () => {
  // `display current-configuration` indents global lines: the keyword stays in the name.
  const text = '#\n sysname R1\n#\n';
  const messages = (config: string): string[] =>
    new RuleEngine().run(parseExample('huawei', config), [SysnameRequired]).map((r) => r.message);

  test('as written', () => {
    expect(messages(text)).toEqual(['System name is configured: sysname R1']);
  });
  for (const mode of ['double', 'tab', 'mixed'] as const) {
    test(mode, () => {
      expect(respace(text, mode)).not.toBe(text);
      expect(messages(respace(text, mode))).toEqual(['System name is configured: sysname R1']);
    });
  }
  test('an unindented sysname, and one with a trailing space and no name, read as before', () => {
    expect(messages('sysname  R1\n')).toEqual(['System name is configured: R1']);
    expect(messages('sysname \n')).toEqual(['System name is empty.']);
  });
});
