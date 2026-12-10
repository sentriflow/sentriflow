import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import ts from 'typescript';

const vendors = fileURLToPath(new URL('../packages/core/src/parser/vendors/', import.meta.url));
const artifact = 'detectionReaders.generated.ts';
const readers = [
  {
    module: 'detectionSample',
    name: 'detectionSample',
    observer: 'onSegment',
    argumentCount: 3,
    callCount: 3,
    imports: ['DETECTION_SAMPLE', 'configurationStart', 'wholeLines'],
    functions: ['detectionSample', 'configurationStart', 'wholeLines'],
    constants: ['DETECTION_SAMPLE', 'MAX_COMMENT_PREAMBLE', 'MAX_PARTIAL_LINE', 'PREAMBLE_LINE'],
    mathMethod: 'max',
  },
  {
    module: 'detectionSetForm',
    name: 'matchSetFormVendor',
    observer: 'onMatch',
    argumentCount: 4,
    callCount: 2,
    imports: ['JUNOS_SET_MARKER', 'SET_FORM_LINE', 'SET_FORM_SCAN', 'VYOS_SET_MARKERS'],
    functions: ['matchSetFormVendor'],
    constants: ['JUNOS_SET_MARKER', 'SET_FORM_LINE', 'SET_FORM_SCAN', 'SHARED_SET_STATEMENT', 'VYOS_SET_MARKERS'],
    mathMethod: 'min',
  },
] as const;

type Reader = (typeof readers)[number];
type Fail = (node: ts.Node, message: string) => never;

/** The two source modules define their own shared constants and helpers. */
function canonicalBindings(source: ts.SourceFile, reader: Reader, fail: Fail): Map<string, ts.Declaration> {
  const bindings = new Map<string, ts.Declaration>();
  const functions = new Set<string>(reader.functions);
  const constants = new Set<string>(reader.constants);
  const shared = new Set<string>(reader.imports);
  for (const statement of source.statements) {
    const modifiers = ts.canHaveModifiers(statement) ? ts.getModifiers(statement) : undefined;
    const exported = modifiers?.[0]?.kind === ts.SyntaxKind.ExportKeyword;
    if (modifiers?.length && (!exported || modifiers.length !== 1)) {
      fail(statement, 'Unsupported canonical reader modifier');
    }
    let declaration: ts.Declaration;
    let name: string;
    if (ts.isFunctionDeclaration(statement) && statement.name && statement.body && !statement.asteriskToken) {
      declaration = statement;
      name = statement.name.text;
      if (!functions.delete(name)) fail(statement, 'Unsupported canonical module binding ' + name);
    } else if (ts.isVariableStatement(statement) && (statement.declarationList.flags & ts.NodeFlags.Const) !== 0) {
      const [binding] = statement.declarationList.declarations;
      if (statement.declarationList.declarations.length !== 1 || !binding || !ts.isIdentifier(binding.name)) {
        return fail(statement, 'Expected a single stable reader module binding');
      }
      declaration = binding;
      name = binding.name.text;
      if (!constants.delete(name)) fail(binding, 'Unsupported canonical module binding ' + name);
      const value = binding.initializer;
      if (!value || !(ts.isNumericLiteral(value) || ts.isRegularExpressionLiteral(value) ||
          ts.isArrayLiteralExpression(value) && value.elements.every(ts.isRegularExpressionLiteral) ||
          ts.isBinaryExpression(value) && value.operatorToken.kind === ts.SyntaxKind.AsteriskToken &&
            ts.isNumericLiteral(value.left) && ts.isNumericLiteral(value.right))) {
        fail(binding, 'Unsupported canonical module initializer for ' + name);
      }
    } else {
      return fail(statement, 'Unsupported canonical reader module statement');
    }
    if (shared.has(name) && !exported) fail(statement, 'Reader dependency must remain exported: ' + name);
    bindings.set(name, declaration);
  }
  if (functions.size || constants.size) fail(source, 'Missing canonical reader bindings: ' + [...functions, ...constants].join(', '));
  return bindings;
}

function checkReaderDependencies(
  source: ts.SourceFile, body: ts.Block, reader: Reader, bindings: ReadonlyMap<string, ts.Declaration>,
  dropped: ReadonlySet<ts.ExpressionStatement>, fail: Fail,
): void {
  // Bind just the canonical source file. The only admitted library reference
  // in a projected reader is its exact standard Math method.
  const options = { noLib: true, noResolve: true, module: ts.ModuleKind.ESNext };
  const host = ts.createCompilerHost(options);
  host.getSourceFile = (name) => name === source.fileName ? source : undefined;
  const checker = ts.createProgram([source.fileName], options, host).getTypeChecker();
  const shared = new Set<string>(reader.imports);
  const check = (node: ts.Node): void => {
    if (ts.isTypeNode(node) || (ts.isExpressionStatement(node) && dropped.has(node))) return;
    if (ts.isIdentifier(node) && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) {
      const symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
        ? checker.getShorthandAssignmentValueSymbol(node.parent)
        : checker.getSymbolAtLocation(node);
      const [owner] = symbol?.declarations ?? [];
      const local = owner && owner.getSourceFile() === source &&
        (ts.isParameter(owner) && owner.parent === body.parent || owner.pos >= body.pos && owner.end <= body.end);
      const canonical = owner && shared.has(node.text) && bindings.get(node.text) === owner;
      const standardMath = !symbol && node.text === 'Math' && ts.isPropertyAccessExpression(node.parent) &&
        node.parent.expression === node && node.parent.name.text === reader.mathMethod;
      if (!local && !canonical && !standardMath) fail(node, 'Unsupported reader dependency ' + node.text);
    }
    ts.forEachChild(node, check);
  };
  check(body);
}

function inertObserverArgument(node: ts.Expression): boolean {
  if (ts.isIdentifier(node) || ts.isStringLiteral(node) || ts.isNumericLiteral(node)) return true;
  if (ts.isPropertyAccessExpression(node)) {
    return !node.questionDotToken && node.name.text === 'length' && ts.isIdentifier(node.expression) &&
      ['sample', 'prefix', 'body'].includes(node.expression.text);
  }
  return ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken &&
    ts.isPropertyAccessExpression(node.left) && inertObserverArgument(node.left) && ts.isNumericLiteral(node.right);
}

/** The only specialization is dropping standalone optional calls to a final observer. */
function projectReader(text: string, reader: Reader): string {
  const source = ts.createSourceFile(reader.module + '.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const fail = (node: ts.Node, message: string): never => {
    const { line, character } = source.getLineAndCharacterOfPosition(node.getStart(source));
    throw new Error(`${source.fileName}:${line + 1}:${character + 1}: ${message}`);
  };
  const bindings = canonicalBindings(source, reader, fail);
  const candidates = source.statements.filter((statement): statement is ts.FunctionDeclaration =>
    ts.isFunctionDeclaration(statement) && statement.name?.text === reader.name,
  );
  const declaration = candidates[0];
  if (candidates.length !== 1 || !declaration?.body || !declaration.name || !declaration.type ||
      declaration.modifiers?.length !== 1 || declaration.modifiers[0]?.kind !== ts.SyntaxKind.ExportKeyword ||
      declaration.asteriskToken || declaration.typeParameters?.length || declaration.parameters.length !== 2) {
    return fail(declaration ?? source, 'Expected the canonical exported reader ' + reader.name);
  }
  const [input, observer] = declaration.parameters;
  if (!input || !ts.isIdentifier(input.name) || input.name.text !== 'configText' ||
      input.type?.kind !== ts.SyntaxKind.StringKeyword || input.questionToken || input.initializer ||
      input.modifiers?.length || input.dotDotDotToken || !observer || !ts.isIdentifier(observer.name) ||
      observer.name.text !== reader.observer || observer.type?.kind !== ts.SyntaxKind.FunctionType ||
      !observer.questionToken || observer.initializer || observer.modifiers?.length || observer.dotDotDotToken) {
    return fail(declaration, 'Expected a text argument and the final optional observer ' + reader.observer);
  }

  const dropped = new Set<ts.ExpressionStatement>();
  const scan = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && node.text === reader.observer) {
      const call = node.parent;
      const statement = call.parent;
      // Requiring every occurrence to be a direct call also rejects shadowing,
      // forwarding and assignment of the formal inside the reader.
      if (!ts.isCallExpression(call) || call.expression !== node || !call.questionDotToken ||
          !ts.isExpressionStatement(statement) || statement.expression !== call || !ts.isBlock(statement.parent)) {
        fail(node, 'Observer uses must be standalone optional calls to ' + reader.observer);
      } else if (call.arguments.length !== reader.argumentCount || !call.arguments.every(inertObserverArgument)) {
        fail(call, 'Unsupported observer arguments for ' + reader.observer);
      } else {
        dropped.add(statement);
      }
    } else if (ts.isWithStatement(node) || (ts.isIdentifier(node) && ['arguments', 'eval'].includes(node.text))) {
      fail(node, 'Unsupported reflective access in ordinary reader');
    }
    ts.forEachChild(node, scan);
  };
  scan(declaration.body);
  if (dropped.size !== reader.callCount) {
    return fail(declaration, 'Unexpected number of optional observer calls in ' + reader.name);
  }
  checkReaderDependencies(source, declaration.body, reader, bindings, dropped, fail);

  const projected = ts.transform(declaration.body, [(context) => {
    const visit: ts.Visitor = (node) => ts.isExpressionStatement(node) && dropped.has(node)
      ? undefined
      : ts.visitEachChild(node, visit, context);
    return (body) => ts.visitEachChild(body, visit, context);
  }]);
  try {
    const body = projected.transformed[0];
    if (!body) return fail(declaration, 'Missing projected reader body');
    const ordinary = ts.factory.updateFunctionDeclaration(
      declaration, declaration.modifiers, undefined, declaration.name, undefined, [input],
      declaration.type, body,
    );
    return ts.createPrinter({ newLine: ts.NewLineKind.LineFeed }).printNode(ts.EmitHint.Unspecified, ordinary, source);
  } finally {
    projected.dispose();
  }
}

export function compileDetectionReaders(load: (file: string) => string): string {
  const imports = readers.map(({ module, imports }) => "import { " + imports.join(', ') + " } from './" + module + "';");
  const functions = readers.map((reader) => projectReader(load(reader.module + '.ts'), reader));
  return [
    '// Generated by scripts/generate-detection-readers.ts from the canonical readers.',
    imports.join('\n'),
    ...functions,
  ].join('\n\n') + '\n';
}

if (import.meta.main) {
  try {
    const { values } = parseArgs({ options: { check: { type: 'boolean' }, output: { type: 'string' } } });
    const output = values.output ?? join(vendors, artifact);
    const generated = compileDetectionReaders((name) => readFileSync(join(vendors, name), 'utf8'));
    if (!values.check) writeFileSync(output, generated);
    else if (!existsSync(output) || readFileSync(output, 'utf8') !== generated) {
      const state = existsSync(output) ? 'stale' : 'missing';
      throw new Error(basename(output) + ' is ' + state + '; run bun scripts/generate-detection-readers.ts');
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
