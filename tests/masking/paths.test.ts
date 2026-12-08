// Masking is security behaviour: a planted secret must not show on any path a secret leaves the
// engine by. Fixed cases of five families of known hard shapes (a quote inside a word before the
// secret, a storage marker or type word, astral characters and a split surrogate pair, a password whose
// secret depends on its section, default SNMP communities beside look-alikes), every vendor each names,
// on every path: the line maskers (text, words, spans, value offset), result messages and node ids, the
// sanitiser in both modes, the CLI's SARIF document, and the playground's scan and sanitiser. A secret,
// or any nine-character run of it, is never shown (outside a family, shape and path that
// scripts/corpus/mask-exceptions.json lists as known at 0.18.0); a default community (`public`, `PRIVATE`) stays shown
// wherever the maskers show it.

import { describe, expect, test } from 'bun:test';
import { ConfigDocument, RuleEngine, SchemaAwareParser, getVendor, sanitizeConfig, type IRule, type RuleResult } from '../../packages/core/src/index';
import { secretSpans } from '../../packages/core/src/engine/secrets/spans';
import { lineSecretContexts, nestedSecretLines } from '../../packages/core/src/engine/secrets/contexts';
import { SECRET_MASK, maskSecretText, maskSecretWords, secretValueOffset } from '../../packages/core/src/engine/secrets/project';
import { getRulesByVendor } from '../../packages/rules-default/src/index';
import { buildMultiFileSarif, maskedLinesOf, sarifHashInput } from '../../packages/cli/src/sarif';
import { scanConfig } from '../../scripts/browser-entry';
import { sanitizeForShare } from '../../scripts/browser-sanitize-entry';
import { hasWord, plantedCases, type MaskFamily, type PlantedCase } from '../../scripts/corpus/mask-cases';
import { MIN_CASES_FOR_EVERY_SHAPE, exceptionKey, exceptionKeys, loadExceptions, type MaskPath } from '../../scripts/corpus/mask-paths';

const FAMILIES: ReadonlySet<MaskFamily> = new Set<MaskFamily>(['in-word-quote', 'storage-marker', 'surrogate', 'nested-password', 'snmp-default']);

/** Every shape of the five families: enough cases for the generator to reach every shape of every family. */
const CASES: readonly PlantedCase[] = [...plantedCases(29, MIN_CASES_FOR_EVERY_SHAPE)].filter((c) => FAMILIES.has(c.family));

/** A rule that repeats every node's id and words, as a rule quoting its node would. */
const ECHO: IRule = {
  id: 'T-ECHO-PATHS',
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node) => ({ passed: false, message: `${node.id} [${node.params.join('|')}]`, ruleId: 'T-ECHO-PATHS', nodeId: node.id, level: 'warning', loc: node.loc }),
};

/** The nine-character runs of each secret. */
const runsOf = (secrets: readonly string[]): string[] =>
  secrets.flatMap((s) => Array.from({ length: s.length - 8 }, (_, i) => s.slice(i, i + 9)));

const spansMasked = (line: string, context: { snmp: boolean; nested: boolean; whole?: boolean }): string => {
  let out = '';
  let at = 0;
  for (const span of secretSpans(line, context)) {
    out += line.slice(at, span.start) + SECRET_MASK;
    at = span.end;
  }
  return out + line.slice(at);
};

/** Each path's output on one case. */
function outputs(c: PlantedCase): Record<string, string> {
  const nodes = new SchemaAwareParser({ vendor: getVendor(c.parseAs) }).parse(c.text);
  const lines = c.text.split('\n');
  const scopes = lineSecretContexts(nodes);
  const nested = nestedSecretLines(nodes);
  const masked: Record<'T' | 'W' | 'S' | 'O', string[]> = { T: [], W: [], S: [], O: [] };
  for (const [index, scope] of scopes) {
    const line = lines[index];
    if (line === undefined) continue;
    const context = { snmp: scope.snmp, nested: nested.has(index), ...(scope.whole ? { whole: true } : {}) };
    const offset = secretValueOffset(line, context);
    masked.T.push(maskSecretText(line, context));
    masked.W.push(maskSecretWords(line, context));
    masked.S.push(spansMasked(line, context));
    masked.O.push(offset < 0 ? line : line.slice(0, offset) + SECRET_MASK);
  }
  // the document the engine runs on, with its text and vendor, as a scan builds it
  const document = ConfigDocument.from({ roots: nodes, text: c.text, vendor: getVendor(c.parseAs) });
  const results: RuleResult[] = new RuleEngine().run(nodes, [...getRulesByVendor(c.parseAs), ECHO]);
  const failed = results.filter((r) => !r.passed);
  const maskedLines = maskedLinesOf(document, failed);
  const sarif = buildMultiFileSarif([{ filePath: 'case.cfg', results: failed, maskedLines }]);
  return {
    T: masked.T.join('\n'),
    W: masked.W.join('\n'),
    S: masked.S.join('\n'),
    O: masked.O.join('\n'),
    M: results.map((r) => `${r.message}\n${r.remediation ?? ''}`).join('\n'),
    N: results.map((r) => r.nodeId).join('\n'),
    Z0: sanitizeConfig(c.text, { vendorId: c.parseAs, keepText: false }).text,
    Z1: sanitizeConfig(c.text, { vendorId: c.parseAs, keepText: true }).text,
    sarif: JSON.stringify(sarif),
    // the text each result's SARIF fingerprint is the hash of
    fingerprint: failed.map((r) => sarifHashInput(r, maskedLines, '<case>')).join('\n'),
    scanConfig: JSON.stringify(scanConfig(c.text, c.parseAs)),
    sanitizeForShare: `${sanitizeForShare(c.text, c.parseAs, false).text}\n${sanitizeForShare(c.text, c.parseAs, true).text}`,
  };
}

/** The masking path each output belongs to. */
const PATH_OF: Readonly<Record<string, MaskPath>> = { sarif: 'F', fingerprint: 'F', scanConfig: 'P', sanitizeForShare: 'P' };

/**
 * Reveals known at 0.18.0, listed in scripts/corpus/mask-exceptions.json by family, shape and path. An
 * entry leaves the file when the change that closes it lands, and its cases are then checked here again.
 */
const KNOWN: ReadonlySet<string> = exceptionKeys(loadExceptions());

/** The paths where the maskers show a default community (the text and offset forms mask to the end of the line). */
const SHOWS_DEFAULTS = ['W', 'S', 'M', 'N', 'Z0', 'Z1', 'sarif', 'sanitizeForShare'];

describe('a planted secret is shown on no masking path', () => {
  test('every shape of the five families is here', () => {
    for (const family of FAMILIES) expect(CASES.some((c) => c.family === family)).toBe(true);
    expect(CASES.some((c) => c.shown.length > 0)).toBe(true);
  });

  const seen = new Map<string, number>();
  for (const c of CASES) {
    const key = `${c.family} ${c.vendor}`;
    const n = (seen.get(key) ?? 0) + 1;
    seen.set(key, n);
    test(`${key} #${n}`, () => {
      const runs = runsOf(c.secrets);
      for (const [path, text] of Object.entries(outputs(c))) {
        const shown = runs.filter((run) => text.includes(run));
        if (!KNOWN.has(exceptionKey(c.family, c.shape, PATH_OF[path] ?? (path as MaskPath)))) expect([path, shown.length]).toEqual([path, 0]);
        if (SHOWS_DEFAULTS.includes(path)) for (const word of c.shown) expect([path, word, hasWord(text, word)]).toEqual([path, word, true]);
      }
    });
  }
});
