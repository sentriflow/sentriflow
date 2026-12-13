/**
 * Every message the extension shows starts with "SentriFlow: ", and so does
 * every quick pick, input box and progress title. The extension's own text
 * never spells the name another way ("SENTRIFLOW", "Sentriflow"): status bar
 * item, titles, logs. The calls are found by parsing the sources, so a new
 * message or title without the prefix fails here.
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
const { suppressPathsMessage } = await import('../src/services/suppressionHelpers');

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

function where(node: ts.Node): string {
  const sf = node.getSourceFile();
  return `${sf.fileName}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
}

/** The literal text before the first substitution, or undefined for a non-literal. */
function literalHead(node: ts.Node): string | undefined {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) return node.head.text;
  return undefined;
}

/** The literals an argument can be: a literal, or each branch of a conditional. */
function literalsOf(node: ts.Node): (string | undefined)[] {
  if (ts.isConditionalExpression(node)) return [...literalsOf(node.whenTrue), ...literalsOf(node.whenFalse)];
  if (ts.isParenthesizedExpression(node)) return literalsOf(node.expression);
  return [literalHead(node)];
}

/**
 * The initializer of the `const`/`let` named `name` that is in scope at
 * `from`: the nearest enclosing block (or the file) that declares it.
 */
function declarationInScope(from: ts.Node, name: string): ts.Expression | undefined {
  for (let node: ts.Node | undefined = from.parent; node !== undefined; node = node.parent) {
    if (!ts.isBlock(node) && !ts.isSourceFile(node) && !ts.isModuleBlock(node) && !ts.isCaseClause(node)) continue;
    for (const statement of node.statements) {
      if (!ts.isVariableStatement(statement)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.name.text === name) return declaration.initializer;
      }
    }
  }
  return undefined;
}

/** A text is right when it starts with the prefix once. */
function prefixed(text: string | undefined): boolean {
  return text !== undefined && text.startsWith(PREFIX) && !text.startsWith(PREFIX + 'SentriFlow');
}

/** The name of the method a call invokes: `a.b(...)`, `a['b'](...)` or a bare `b(...)` (destructured). */
function calledName(call: ts.CallExpression): string | undefined {
  const callee = call.expression;
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
  if (ts.isElementAccessExpression(callee)) return literalHead(callee.argumentExpression);
  if (ts.isIdentifier(callee)) return callee.text;
  return undefined;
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
  'suppressPathsMessage',
  'message.text', // scanFeedback's messages, checked below
]);

/** The name of a non-literal argument: an identifier, a property path or the called function. */
function nameOf(node: ts.Expression): string {
  if (ts.isCallExpression(node)) return nameOf(node.expression);
  return node.getText();
}

const MESSAGE = /^show(Information|Warning|Error)Message$/;

/** The calls that show a title, and which argument holds their options. */
const TITLED = new Map([
  ['showQuickPick', 1],
  ['showInputBox', 0],
  ['withProgress', 0],
  ['showOpenDialog', 0],
  ['showSaveDialog', 0],
]);

describe('message prefix', () => {
  test('every message starts with "SentriFlow: "', () => {
    const wrong: string[] = [];
    let count = 0;
    for (const file of sourceFiles()) {
      walk(parse(file), (node) => {
        if (!ts.isCallExpression(node)) return;
        const name = calledName(node);
        if (name === undefined || !MESSAGE.test(name)) return;
        count++;
        const first = node.arguments[0];
        if (first === undefined) {
          wrong.push(`${where(node)}: no message`);
          return;
        }
        let candidates = literalsOf(first);
        if (candidates.includes(undefined) && ts.isIdentifier(first)) {
          const init = declarationInScope(node, first.text);
          if (init !== undefined && literalsOf(init).every((t) => t !== undefined)) candidates = literalsOf(init);
        }
        if (candidates.includes(undefined)) {
          if (!CHECKED_ELSEWHERE.has(nameOf(first))) wrong.push(`${where(node)}: ${first.getText()}`);
          return;
        }
        for (const text of candidates) {
          if (!prefixed(text)) wrong.push(`${where(node)}: ${JSON.stringify(text)}`);
        }
      });
    }
    expect(wrong).toEqual([]);
    expect(count).toBeGreaterThan(80);
  });

  test('every quick pick, input box and progress title starts with "SentriFlow: "', () => {
    const wrong: string[] = [];
    let titled = 0;
    for (const file of sourceFiles()) {
      walk(parse(file), (node) => {
        if (!ts.isCallExpression(node)) return;
        const name = calledName(node);
        const index = name === undefined ? undefined : TITLED.get(name);
        if (index === undefined) return;
        const options = node.arguments[index];
        if (options === undefined || !ts.isObjectLiteralExpression(options)) {
          wrong.push(`${where(node)}: ${name} without an options object literal`);
          return;
        }
        const title = options.properties.find(
          (p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === 'title',
        );
        if (title === undefined) {
          wrong.push(`${where(node)}: ${name} without a title`);
          return;
        }
        titled++;
        for (const text of literalsOf(title.initializer)) {
          if (!prefixed(text)) wrong.push(`${where(title)}: ${title.initializer.getText()}`);
        }
      });
    }
    expect(wrong).toEqual([]);
    expect(titled).toBeGreaterThan(15);
  });

  test('every title: and placeHolder: in src is a prefixed title or a plain placeholder', () => {
    const wrong: string[] = [];
    for (const file of sourceFiles()) {
      walk(parse(file), (node) => {
        // property assignments (`{ title: ... }`) and writes (`picker.title = ...`)
        let key: string | undefined;
        let value: ts.Expression | undefined;
        let owner: ts.Node | undefined;
        if (ts.isPropertyAssignment(node)) {
          key = node.name.getText();
          value = node.initializer;
          owner = node.parent;
        } else if (
          ts.isBinaryExpression(node) &&
          node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
          ts.isPropertyAccessExpression(node.left)
        ) {
          key = node.left.name.text;
          value = node.right;
        }
        if (value === undefined || key === undefined) return;
        if (key === 'title') {
          // a vscode.Command ({ command, title }) names a button or link, not a heading
          const isCommand =
            owner !== undefined &&
            ts.isObjectLiteralExpression(owner) &&
            owner.properties.some((p) => p.name?.getText() === 'command');
          if (isCommand) return;
          for (const text of literalsOf(value)) if (!prefixed(text)) wrong.push(`${where(node)}: title ${value.getText()}`);
        }
        if (key === 'placeHolder' || key === 'placeholder') {
          for (const text of literalsOf(value)) {
            // the title carries the prefix; a placeholder says what to pick or type
            if (text === undefined || /sentriflow/i.test(text)) wrong.push(`${where(node)}: placeHolder ${value.getText()}`);
          }
        }
      });
    }
    expect(wrong).toEqual([]);
  });

  test('values from helpers', () => {
    for (const text of [
      NO_EDITOR_TEXT,
      NO_FRAMEWORK_MAPPINGS_MESSAGE,
      filterAppliedMessage({ kind: 'all' }),
      filterAppliedMessage({ kind: 'framework', framework: { slug: 'x', label: 'X' } } as never),
      unknownFilterWarning('cis'),
      folderNeededText('edge.cfg'),
      suppressPathsMessage(['NET-1'], ['a.cfg'], { added: 1, existing: 0 }),
      suppressPathsMessage(['*'], ['**'], { added: 0, existing: 1 }),
      findingsText(0, 'edge.cfg'),
      findingsText(3, 'edge.cfg'),
    ]) {
      expect({ text, prefixed: prefixed(text) }).toEqual({ text, prefixed: true });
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
        if (!prefixed(text)) wrong.push(value.getText());
      }
    });
    expect(count).toBeGreaterThan(8);
    expect(wrong).toEqual([]);
  });

  test('no text spells the name another way or repeats the prefix (status bar, titles, logs)', () => {
    const found: string[] = [];
    for (const file of sourceFiles()) {
      walk(parse(file), (node) => {
        const isText =
          ts.isStringLiteral(node) ||
          ts.isNoSubstitutionTemplateLiteral(node) ||
          ts.isTemplateHead(node) ||
          ts.isTemplateMiddle(node) ||
          ts.isTemplateTail(node);
        if (!isText) return;
        const text = node.text;
        // "SentriFlow" is the name; "sentriflow" is an id (setting, command, file)
        const odd = Array.from(text.matchAll(/sentriflow/gi), (m) => m[0]).filter((m) => m !== 'SentriFlow' && m !== 'sentriflow');
        if (odd.length > 0 || text.includes(`${PREFIX}SentriFlow:`)) found.push(`${where(node)}: ${JSON.stringify(text)}`);
      });
      const source = readFileSync(join(PKG_DIR, file), 'utf8').replaceAll('__SENTRIFLOW_FRAMEWORKS__', '');
      if (source.includes('SENTRIFLOW')) found.push(`${file}: SENTRIFLOW`);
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
      if (file === 'src/ui/statusBar.ts') expect(texts.length).toBeGreaterThan(0);
      for (const text of texts) {
        expect({ file, text }).toEqual({ file, text: expect.stringMatching(/^\$\([a-z~-]+\) SentriFlow(: |$)/) });
      }
    }
  });
});
