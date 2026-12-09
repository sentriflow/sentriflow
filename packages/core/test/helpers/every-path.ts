// packages/core/test/helpers/every-path.ts
//
// One configuration read on every masking path of the engine, for tests that check a secret is hidden
// wherever it can leave: per source line the masked text (T), the masked words (W), the spans (S) and
// the value offset (O) in the line's context from the secret index, and the index's masked line (L);
// the message (M) and node id (N) of a rule that echoes every node; the sanitiser without and with kept
// text (Z0, Z1). Lines are split at `\n`, a trailing `\r` dropped, and every output joins its lines
// with `\n`.

import { expect } from 'bun:test';
import {
  ConfigDocument,
  RuleEngine,
  SECRET_MASK,
  SchemaAwareParser,
  SecretIndex,
  getVendor,
  maskSecretText,
  maskSecretWords,
  sanitizeConfig,
  secretValueOffset,
  type IRule,
  type SecretLineContext,
} from '../../src';
import { secretSpans } from '../../src/engine/secrets/spans';

/** A key in one case: it reads as an option word where nothing says it is a value. */
export const K1 = 'example-q7v2m9x';
/** A key in mixed case. */
export const K2 = 'Example-Zt4Rw8Kp';
/** A key where a form needs a number. */
export const D1 = '40917738215';

export type CorePath = 'T' | 'W' | 'S' | 'O' | 'L' | 'M' | 'N' | 'Z0' | 'Z1';

const CORE_PATHS: readonly CorePath[] = ['T', 'W', 'S', 'O', 'L', 'M', 'N', 'Z0', 'Z1'];

/** The lines of `text`: split at `\n`, a trailing `\r` dropped. */
const linesOf = (text: string): string[] => text.split('\n').map((line) => line.replace(/\r$/, ''));

/** `text` parsed as `vendor`, as a document with its text, vendor and layout, as a scan builds it. */
export function parsedDocument(vendor: string, text: string): ConfigDocument {
  const schema = getVendor(vendor);
  const parser = new SchemaAwareParser({ vendor: schema });
  const roots = parser.parse(text);
  return ConfigDocument.from({ roots, text, vendor: schema, inputFormat: parser.getInputFormat(), inactive: parser.getInactive() });
}

/** The secret index's context of every source line of `doc`, by its line number (from `doc.startLine`). */
export function lineContextsOf(doc: ConfigDocument): Map<number, SecretLineContext> {
  const index = SecretIndex.of(doc);
  const out = new Map<number, SecretLineContext>();
  const count = (doc.text ?? '').split('\n').length;
  for (let i = 0; i < count; i++) out.set(doc.startLine + i, index.lineContext(doc.startLine + i));
  return out;
}

/** A rule that reports every node with its id and words, as a rule quoting its node would. */
const ECHO: IRule = {
  id: 'T-ECHO-EVERY-PATH',
  metadata: { level: 'warning', obu: 'test', owner: 'test' },
  check: (node) => ({
    passed: false,
    message: `${node.id} [${node.params.join('|')}]`,
    ruleId: 'T-ECHO-EVERY-PATH',
    nodeId: node.id,
    level: 'warning',
    loc: node.loc,
  }),
};

const spansMasked = (line: string, context: SecretLineContext): string => {
  let out = '';
  let at = 0;
  for (const span of secretSpans(line, context)) {
    out += line.slice(at, span.start) + SECRET_MASK;
    at = span.end;
  }
  return out + line.slice(at);
};

/** Every core masking path's output on `text` read as `vendor`. */
export function coreOutputs(vendor: string, text: string): Record<CorePath, string> {
  const doc = parsedDocument(vendor, text);
  const index = SecretIndex.of(doc);
  const contexts = lineContextsOf(doc);
  const lines: Record<'T' | 'W' | 'S' | 'O' | 'L', string[]> = { T: [], W: [], S: [], O: [], L: [] };
  linesOf(text).forEach((line, i) => {
    const number = doc.startLine + i;
    const context = contexts.get(number) ?? {};
    const offset = secretValueOffset(line, context);
    lines.T.push(maskSecretText(line, context));
    lines.W.push(maskSecretWords(line, context));
    lines.S.push(spansMasked(line, context));
    lines.O.push(offset < 0 ? line : line.slice(0, offset) + SECRET_MASK);
    lines.L.push(index.maskedLine(number));
  });
  const results = new RuleEngine().run(doc, [ECHO]);
  const sanitised = (keepText: boolean): string => linesOf(sanitizeConfig(text, { vendorId: vendor, keepText }).text).join('\n');
  return {
    T: lines.T.join('\n'),
    W: lines.W.join('\n'),
    S: lines.S.join('\n'),
    O: lines.O.join('\n'),
    L: lines.L.join('\n'),
    M: results.map((r) => `${r.message}\n${r.remediation ?? ''}`).join('\n'),
    N: results.map((r) => r.nodeId).join('\n'),
    Z0: sanitised(false),
    Z1: sanitised(true),
  };
}

/** The nine-character runs of a secret (the secret itself when it is shorter). */
const runsOf = (secret: string): string[] => {
  const out: string[] = [];
  for (let i = 0; i + 9 <= secret.length; i++) out.push(secret.slice(i, i + 9));
  return out.length > 0 ? out : [secret];
};

/** `<path>:<secret>` for each secret shown on a path, whole or by any nine-character run of it. */
export function revealsIn(outputs: Record<CorePath, string>, secrets: readonly string[]): string[] {
  const found: string[] = [];
  for (const path of CORE_PATHS) {
    const text = outputs[path];
    for (const secret of secrets) if (runsOf(secret).some((run) => text.includes(run))) found.push(`${path}:${secret}`);
  }
  return found;
}

/** No secret shows on any core path, and each `shown` word stays in the masked words, the messages and the sanitised text. */
export function expectHiddenEverywhere(vendor: string, text: string, secrets: readonly string[], shown: readonly string[] = []): void {
  const outputs = coreOutputs(vendor, text);
  expect(revealsIn(outputs, secrets)).toEqual([]);
  for (const word of shown) {
    for (const path of ['W', 'M', 'Z0'] as const) expect([path, word, outputs[path].includes(word)]).toEqual([path, word, true]);
  }
}
