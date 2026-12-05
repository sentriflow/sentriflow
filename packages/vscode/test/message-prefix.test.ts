/**
 * Every message the extension shows starts with "SentriFlow: ", and the
 * extension's own text never says "SENTRIFLOW" (status bar item, quick pick
 * titles, logs). The calls are found by parsing the sources, so a new
 * message without the prefix fails here.
 */
import { describe, expect, test } from 'bun:test';
import './fake-vscode';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { NO_EDITOR_TEXT, findingsText } from '../src/services/scanFeedback';
import {
  NO_FRAMEWORK_MAPPINGS_MESSAGE,
  filterAppliedMessage,
  unknownFilterWarning,
} from '../src/frameworks/frameworkText';

const { folderNeededText } = await import('../src/commands/suppressions');

const PREFIX = 'SentriFlow: ';
const PKG_DIR = join(import.meta.dir, '..');
const SRC_DIR = join(PKG_DIR, 'src');

/** Every .ts file under src, relative to the package (forward slashes). */
function sourceFiles(dir = SRC_DIR): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(full);
    return entry.name.endsWith('.ts') ? [relative(PKG_DIR, full).split('\\').join('/')] : [];
  });
}

function parse(file: string): ts.SourceFile {
  return ts.createSourceFile(file, readFileSync(join(PKG_DIR, file), 'utf8'), ts.ScriptTarget.Latest, true);
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

/** The literal text before the first substitution, or undefined for a non-literal. */
function literalHead(node: ts.Node): string | undefined {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) return node.head.text;
  return undefined;
}

/** The literals a message argument can be: a literal, or each branch of a conditional. */
function literalsOf(node: ts.Node): (string | undefined)[] {
  if (ts.isConditionalExpression(node)) return [...literalsOf(node.whenTrue), ...literalsOf(node.whenFalse)];
  if (ts.isParenthesizedExpression(node)) return literalsOf(node.expression);
  return [literalHead(node)];
}

/** A local `const name = <literal>` in the same file. */
function localConst(sf: ts.SourceFile, name: string): ts.Expression | undefined {
  let found: ts.Expression | undefined;
  walk(sf, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === name && node.initializer) {
      found = node.initializer;
    }
  });
  return found;
}

/**
 * Message arguments that are not literals: the text comes from a function or
 * constant whose value is checked below ('values from helpers').
 */
const CHECKED_ELSEWHERE = new Set([
  'NO_EDITOR_TEXT',
  'NO_FRAMEWORK_MAPPINGS_MESSAGE',
  'filterAppliedMessage',
  'unknownFilterWarning',
  'folderNeededText',
  'message.text', // scanFeedback's messages, checked below
]);

/** The name of a non-literal message argument: an identifier, a property path or the called function. */
function nameOf(node: ts.Expression): string {
  if (ts.isCallExpression(node)) return nameOf(node.expression);
  return node.getText();
}

describe('message prefix', () => {
  test('every message starts with "SentriFlow: "', () => {
    const wrong: string[] = [];
    let count = 0;
    for (const file of sourceFiles()) {
      const sf = parse(file);
      walk(sf, (node) => {
        if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return;
        if (!/^show(Information|Warning|Error)Message$/.test(node.expression.name.text)) return;
        count++;
        const where = `${file}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
        const first = node.arguments[0];
        if (first === undefined) {
          wrong.push(`${where}: no message`);
          return;
        }
        let candidates = literalsOf(first);
        if (candidates.includes(undefined) && ts.isIdentifier(first)) {
          const init = localConst(sf, first.text);
          if (init !== undefined && literalsOf(init).every((t) => t !== undefined)) candidates = literalsOf(init);
        }
        if (candidates.includes(undefined)) {
          if (!CHECKED_ELSEWHERE.has(nameOf(first))) wrong.push(`${where}: ${first.getText()}`);
          return;
        }
        for (const text of candidates) {
          if (!text?.startsWith(PREFIX)) wrong.push(`${where}: ${JSON.stringify(text)}`);
        }
      });
    }
    expect(wrong).toEqual([]);
    expect(count).toBeGreaterThan(80);
  });

  test('values from helpers', () => {
    for (const text of [
      NO_EDITOR_TEXT,
      NO_FRAMEWORK_MAPPINGS_MESSAGE,
      filterAppliedMessage({ kind: 'all' }),
      filterAppliedMessage({ kind: 'framework', framework: { slug: 'x', label: 'X' } } as never),
      unknownFilterWarning('cis'),
      folderNeededText('edge.cfg'),
      findingsText(0, 'edge.cfg'),
      findingsText(3, 'edge.cfg'),
    ]) {
      expect({ text, prefixed: text.startsWith(PREFIX) }).toEqual({ text, prefixed: true });
    }
  });

  test("scanFeedback's message texts start with the prefix", () => {
    const wrong: string[] = [];
    let count = 0;
    walk(parse('src/services/scanFeedback.ts'), (node) => {
      let value: ts.Expression | undefined;
      if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name) && node.name.text === 'text') value = node.initializer;
      if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(node.left) &&
        node.left.text === 'text'
      ) {
        value = node.right;
      }
      if (value === undefined) return;
      count++;
      // findingsText() is checked in 'values from helpers'
      if (ts.isCallExpression(value) && nameOf(value) === 'findingsText') return;
      for (const text of literalsOf(value)) {
        if (!text?.startsWith(PREFIX)) wrong.push(value.getText());
      }
    });
    expect(count).toBeGreaterThan(8);
    expect(wrong).toEqual([]);
  });

  test('the extension never writes "SENTRIFLOW" (status bar, titles, logs)', () => {
    const found: string[] = [];
    for (const file of sourceFiles()) {
      readFileSync(join(PKG_DIR, file), 'utf8')
        .split('\n')
        .forEach((line, i) => {
          if (line.replaceAll('__SENTRIFLOW_FRAMEWORKS__', '').includes('SENTRIFLOW')) found.push(`${file}:${i + 1}`);
        });
    }
    expect(found).toEqual([]);
  });

  test('the status bar item reads "SentriFlow"', () => {
    for (const file of ['src/ui/statusBar.ts', 'src/services/scanner.ts']) {
      const texts: (string | undefined)[] = [];
      walk(parse(file), (node) => {
        if (
          ts.isBinaryExpression(node) &&
          node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
          ts.isPropertyAccessExpression(node.left) &&
          node.left.name.text === 'text' &&
          /(^|\.)statusBarItem$/.test(node.left.expression.getText())
        ) {
          texts.push(...literalsOf(node.right));
        }
      });
      expect(texts.length).toBeGreaterThan(3);
      for (const text of texts) {
        expect({ file, text }).toEqual({ file, text: expect.stringMatching(/^\$\([a-z~-]+\) SentriFlow(: |$)/) });
      }
    }
  });
});
