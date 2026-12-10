import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import ts from 'typescript';

/**
 * Compile the fixed vendor decisions from the marker modules. A module has
 * one exported literal row array. Rows use sampleMarker, a registered pattern
 * factory, or a literal ID/vendor/weight/matches object. The supported bounded
 * matchers declare their input roles in the signature. Module-local Boolean
 * helpers opt in with @ordinary-helper and can use local bindings, regexes,
 * bounded loops and other opted-in helpers. @capture marks a witness-only
 * statement, and @ordinary-return marks an early return when witness is absent.
 * Only the explicit tuple and pattern-list forms below lose their labels.
 */
const vendorSchemas = new Map([
  ['arista-eos', 'AristaEOSSchema'],
  ['aruba-aoscx', 'ArubaAOSCXSchema'],
  ['aruba-aosswitch', 'ArubaAOSSwitchSchema'],
  ['aruba-wlc', 'ArubaWLCSchema'],
  ['cisco-nxos', 'CiscoNXOSSchema'],
  ['cumulus-linux', 'CumulusLinuxSchema'],
  ['extreme-exos', 'ExtremeEXOSSchema'],
  ['extreme-voss', 'ExtremeVOSSSchema'],
  ['fortinet-fortigate', 'FortinetFortiGateSchema'],
  ['huawei-vrp', 'HuaweiVRPSchema'],
  ['juniper-junos', 'JuniperJunOSSchema'],
  ['mikrotik-routeros', 'MikroTikRouterOSSchema'],
  ['nokia-sros', 'NokiaSROSSchema'],
  ['paloalto-panos', 'PaloAltoPANOSSchema'],
  ['vyos-vyos', 'VyOSSchema'],
]);

const sharedPatterns = new Map([
  ['NXOS_STATEMENT_MARKERS', './cisco-nxos-statements'],
  ['VYOS_SET_MARKERS', './detectionSetForm'],
  ['JUNOS_SET_MARKER', './detectionSetForm'],
]);
const markerImports = new Set([
  'compatibilityWeight', 'matchesPattern', 'reportSampleLine', 'sampleMarker',
  'DetectionInput', 'DetectionMarker', 'DetectionPattern', 'DetectionWitnessSink',
]);
const witnessBindings = new Set(['witness', 'undefined', 'Set']);

const patternFactories = new Set(['pairedSampleMarker', 'braceBlockMarker', 'indentedBlockMarker']);
const inputTypes = new Map([
  ['sample', 'string'], ['lines', 'readonly string[]'], ['footer', 'string'],
]);
const gateRanks = new Set([1, 59]);
const artifact = 'detectionOrdinary.generated.ts';
const vendorsPath = fileURLToPath(new URL('../packages/core/src/parser/vendors/', import.meta.url));

interface Guard {
  readonly id: string;
  readonly rank: number;
  readonly schema: string;
  readonly condition: string;
  readonly roles: readonly string[];
}

interface Binding {
  readonly value: string;
  readonly type: string;
}

type Predicate = ts.FunctionDeclaration | ts.MethodDeclaration | ts.ArrowFunction;

interface Scope {
  readonly locals: Map<string, Binding>;
  readonly captures: Map<string, 'state' | 'collector'>;
  readonly labels: ReadonlySet<string>;
  readonly inlineRegexes: boolean;
}

function named(node: ts.Node | undefined, value: string): node is ts.Identifier {
  return node !== undefined && ts.isIdentifier(node) && node.text === value;
}

function booleanReturn(node: ts.Statement | undefined, kind: ts.SyntaxKind): boolean {
  return node !== undefined && ts.isReturnStatement(node) && node.expression?.kind === kind;
}

function indent(code: string): string {
  return code.split('\n').map((line) => line ? '  ' + line : line).join('\n');
}

class MarkerModule {
  readonly source: ts.SourceFile;
  readonly guardCode = new Map<string, string>();
  readonly constants = new Map<string, ts.VariableDeclaration>();
  readonly functions = new Map<string, ts.FunctionDeclaration>();
  readonly importedPatterns = new Set<string>();
  private readonly activeHelpers = new Set<string>();
  private readonly captureReporters = new Set<string>();
  private readonly activeReporters = new Set<string>();
  private readonly checkedLabels = new Set<ts.Node>();
  private rowContext = '';

  constructor(readonly file: string, readonly schema: string, source: string) {
    this.source = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const names = new Set<string>();
    const declare = (identifier: ts.Identifier) => {
      if (witnessBindings.has(identifier.text)) this.fail(identifier, 'Module declaration shadows a witness binding');
      if (names.has(identifier.text)) this.fail(identifier, 'Duplicate module binding ' + identifier.text);
      names.add(identifier.text);
    };
    for (const statement of this.source.statements) {
      if (ts.isImportDeclaration(statement)) {
        const bindings = statement.importClause?.namedBindings;
        const path = ts.isStringLiteral(statement.moduleSpecifier) && statement.moduleSpecifier.text;
        if (!bindings || !ts.isNamedImports(bindings) || statement.importClause?.name ||
            !bindings.elements.length || statement.attributes) this.fail(statement, 'Unsupported module import');
        for (const element of bindings.elements) {
          const name = element.name.text;
          if (element.propertyName || !(path === './detectionMarker' ? markerImports.has(name) : sharedPatterns.get(name) === path)) {
            this.fail(element, 'Unsupported module import ' + name);
          }
          declare(element.name);
        }
      } else if (ts.isFunctionDeclaration(statement) && statement.name && statement.body &&
          !statement.modifiers?.length && !statement.asteriskToken) {
        declare(statement.name);
        this.functions.set(statement.name.text, statement);
      } else if (ts.isVariableStatement(statement)) {
        if (!(statement.declarationList.flags & ts.NodeFlags.Const)) this.fail(statement, 'Expected a stable module const');
        for (const declaration of statement.declarationList.declarations) {
          if (!ts.isIdentifier(declaration.name) || !declaration.initializer) {
            this.fail(declaration, 'Unsupported module const declaration');
          }
          declare(declaration.name);
          this.constants.set(declaration.name.text, declaration);
        }
      } else if (ts.isExportDeclaration(statement)) {
        const { exportClause, moduleSpecifier } = statement;
        const binding = exportClause && ts.isNamedExports(exportClause) && exportClause.elements[0];
        if (!binding || !exportClause || !ts.isNamedExports(exportClause) || exportClause.elements.length !== 1 ||
            binding.propertyName || binding.name.text !== 'NXOS_STATEMENT_MARKERS' || !moduleSpecifier ||
            !ts.isStringLiteral(moduleSpecifier) || moduleSpecifier.text !== './cisco-nxos-statements' || statement.attributes) {
          this.fail(statement, 'Unsupported module re-export');
        }
      } else if (!ts.isInterfaceDeclaration(statement) && !ts.isTypeAliasDeclaration(statement)) {
        this.fail(statement, 'Unsupported executable module statement');
      }
    }
    for (const [name, declaration] of this.constants) {
      const initializer = declaration.initializer;
      if (!initializer) this.fail(declaration, 'Expected a module initializer');
      const owner = declaration.parent.parent;
      if (!ts.isVariableStatement(owner)) this.fail(declaration, 'Expected a module const statement');
      if (owner.modifiers?.some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword) &&
          /Markers$/.test(name) && ts.isArrayLiteralExpression(initializer)) continue;
      if (owner.modifiers?.length || !this.inertInitializer(initializer)) {
        this.fail(initializer, 'Unsupported executable module initializer');
      }
    }
  }

  /** Initializers may prepare literal data or attach labels to an imported regex list. */
  private inertInitializer(initializer: ts.Expression): boolean {
    if (ts.isStringLiteral(initializer) || ts.isRegularExpressionLiteral(initializer) || ts.isArrowFunction(initializer)) {
      return true;
    }
    if (ts.isArrayLiteralExpression(initializer)) {
      return initializer.elements.every((element) => this.inertInitializer(element) && !ts.isCallExpression(element));
    }
    if (!ts.isCallExpression(initializer) || !ts.isPropertyAccessExpression(initializer.expression) ||
        initializer.expression.name.text !== 'map' || initializer.questionDotToken ||
        initializer.expression.questionDotToken || !ts.isIdentifier(initializer.expression.expression)) return false;
    const list = initializer.expression.expression.text;
    const path = sharedPatterns.get(list);
    const [mapper] = initializer.arguments;
    if (!path || list === 'JUNOS_SET_MARKER' || !this.imports(list, path) || initializer.arguments.length !== 1 ||
        !mapper || !ts.isArrowFunction(mapper) || mapper.modifiers?.length || mapper.parameters.length !== 2 ||
        !ts.isArrayLiteralExpression(mapper.body) || mapper.body.elements.length !== 2 ||
        mapper.parameters.some(({ name, initializer, dotDotDotToken }) => !ts.isIdentifier(name) || initializer || dotDotDotToken)) {
      return false;
    }
    const [label, pattern] = mapper.body.elements;
    const index = mapper.parameters[1]?.name;
    if (!label || !ts.isBinaryExpression(label) || label.operatorToken.kind !== ts.SyntaxKind.QuestionQuestionToken ||
        !ts.isElementAccessExpression(label.left) || !ts.isIdentifier(label.left.expression) ||
        !index || !ts.isIdentifier(index) || !named(label.left.argumentExpression, index.text) ||
        !ts.isStringLiteral(label.right)) return false;
    const labels = this.constants.get(label.left.expression.text)?.initializer;
    if (!labels || !ts.isArrayLiteralExpression(labels) || !pattern ||
        !(ts.isRegularExpressionLiteral(pattern) || ts.isIdentifier(pattern))) return false;
    return labels.elements.every((entry) => {
      if (ts.isStringLiteral(entry)) return true;
      if (!ts.isArrowFunction(entry)) return false;
      this.checkLabel(entry);
      return true;
    });
  }

  fail(node: ts.Node, message: string): never {
    const { line, character } = this.source.getLineAndCharacterOfPosition(node.getStart(this.source));
    throw new Error(`${this.file}:${line + 1}:${character + 1}${this.rowContext}: ${message}`);
  }

  private tagged(node: ts.Node, tag: string): boolean {
    return this.source.text.slice(node.getFullStart(), node.getStart(this.source)).includes('/* @' + tag + ' */');
  }

  private literal(node: ts.Node | undefined, at: ts.Node): string {
    if (node && ts.isStringLiteral(node)) return node.text;
    return this.fail(node ?? at, 'Expected a string literal');
  }

  private rank(node: ts.Node | undefined, at: ts.Node): number {
    if (!node || !ts.isNumericLiteral(node)) return this.fail(node ?? at, 'Expected a literal integer rank');
    const rank = Number(node.text);
    if (!Number.isInteger(rank) || rank < 1 || rank > 166) this.fail(node, 'Invalid rank ' + rank);
    if (gateRanks.has(rank)) this.fail(node, 'Reserved rank ' + rank);
    return rank;
  }

  private exportRows(): ts.ArrayLiteralExpression {
    const arrays = [...this.constants.entries()].filter(([name, declaration]) =>
      /Markers$/.test(name) && ts.isVariableStatement(declaration.parent.parent) &&
      declaration.parent.parent.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword));
    const array = arrays[0]?.[1].initializer;
    if (arrays.length !== 1 || !array || !ts.isArrayLiteralExpression(array)) {
      this.fail(this.source, 'Expected one exported literal marker array');
    }
    return array;
  }

  private properties(object: ts.ObjectLiteralExpression, keys: readonly string[]): Map<string, ts.ObjectLiteralElementLike> {
    const properties = new Map<string, ts.ObjectLiteralElementLike>();
    for (const property of object.properties) {
      if (!property.name || !ts.isIdentifier(property.name) || !keys.includes(property.name.text) ||
          properties.has(property.name.text)) this.fail(property, 'Unsupported marker property');
      properties.set(property.name.text, property);
    }
    if (properties.size !== keys.length) this.fail(object, 'Missing marker property');
    return properties;
  }

  private vendor(node: ts.Node | undefined, at: ts.Node): string {
    const value = named(node, 'vendorId') ? this.constants.get('vendorId')?.initializer : node;
    const vendor = this.literal(value, at);
    const expected = this.file === 'vyos-vyos.markers.ts' ? 'vyos' : this.file.replace('.markers.ts', '');
    if (vendor !== expected) this.fail(at, 'Invalid vendor ' + vendor + ' (expected ' + expected + ')');
    return vendor;
  }

  private regex(node: ts.Expression, statefulAllowed = false): string {
    if (!ts.isRegularExpressionLiteral(node)) return this.fail(node, 'Unsupported pattern expression');
    if (!statefulAllowed && /[gy]/.test(node.text.slice(node.text.lastIndexOf('/') + 1))) {
      this.fail(node, 'Stateful detection regex');
    }
    return node.text;
  }

  private tuple(node: ts.Node | undefined, at: ts.Node): ts.Expression {
    if (node && ts.isArrayLiteralExpression(node) && node.elements.length === 2 && node.elements[1] &&
        !ts.isSpreadElement(node.elements[1])) return node.elements[1];
    return this.fail(node ?? at, 'Expected an ordered [constituent, pattern] tuple');
  }

  private shared(name: string, at: ts.Node): string {
    const module = sharedPatterns.get(name);
    if (!module || !this.imports(name, module)) return this.fail(at, 'Unsupported shared pattern ' + name);
    this.importedPatterns.add(name);
    return name;
  }

  private imports(name: string, module: string): boolean {
    return this.source.statements.some((statement) => ts.isImportDeclaration(statement) &&
      ts.isStringLiteral(statement.moduleSpecifier) && statement.moduleSpecifier.text === module &&
      statement.importClause?.namedBindings && !statement.importClause.isTypeOnly &&
      ts.isNamedImports(statement.importClause.namedBindings) &&
      statement.importClause.namedBindings.elements.some((element) =>
        !element.propertyName && !element.isTypeOnly && element.name.text === name));
  }

  private canonicalMarkerImport(name: string, at: ts.Node, scope?: Scope): void {
    if (!this.imports(name, './detectionMarker') || scope?.locals.has(name) ||
        scope?.captures.has(name) || scope?.labels.has(name)) {
      this.fail(at, 'Expected the canonical ' + name + ' import');
    }
  }

  private pattern(node: ts.Expression): string {
    return ts.isIdentifier(node) && node.text === 'JUNOS_SET_MARKER'
      ? this.shared(node.text, node)
      : this.regex(node);
  }

  private sharedList(node: ts.SpreadElement): string {
    const name = node.expression;
    const map = ts.isIdentifier(name) && this.constants.get(name.text)?.initializer;
    if (!map || !ts.isCallExpression(map) || !ts.isPropertyAccessExpression(map.expression) ||
        map.expression.name.text !== 'map' || !ts.isIdentifier(map.expression.expression) ||
        map.expression.expression.text === 'JUNOS_SET_MARKER' || map.arguments.length !== 1) {
      return this.fail(node, 'Expected an ordered shared pattern list');
    }
    const mapper = map.arguments[0];
    if (!mapper || !ts.isArrowFunction(mapper) || ts.isBlock(mapper.body) ||
        !mapper.parameters[0] || !ts.isIdentifier(mapper.parameters[0].name) ||
        !named(this.tuple(mapper.body, mapper), mapper.parameters[0].name.text)) {
      return this.fail(node, 'Shared list must preserve each original pattern');
    }
    return this.shared(map.expression.expression.text, node);
  }

  private scope(bindings: Iterable<readonly [string, Binding]>, inlineRegexes: boolean): Scope {
    return { locals: new Map(bindings), captures: new Map(), labels: new Set(), inlineRegexes };
  }

  private binding(name: ts.Identifier, scope: Scope): string {
    if (scope.captures.has(name.text)) return this.fail(name, 'Capture binding is unavailable to the ordinary matcher');
    const local = scope.locals.get(name.text);
    if (local) return local.value;
    if (name.text === 'undefined') return name.text;
    const declaration = this.constants.get(name.text);
    const initializer = declaration?.initializer;
    if (!declaration || !initializer) return this.fail(name, 'Unsupported ordinary binding ' + name.text);

    let expression: string;
    if (this.tagged(declaration.parent.parent, 'ordinary-pattern')) {
      expression = this.pattern(this.patternTuple(initializer, declaration));
    } else if (ts.isRegularExpressionLiteral(initializer)) {
      expression = this.regex(initializer);
      if (scope.inlineRegexes) return expression;
    } else if (ts.isArrayLiteralExpression(initializer)) {
      const tuples = this.tagged(declaration.parent.parent, 'ordinary-pattern-list');
      expression = '[' + initializer.elements.map((element) =>
        this.pattern(tuples ? this.patternTuple(element, declaration) : element)).join(', ') + ']';
    } else {
      return this.fail(name, 'Unsupported ordinary binding ' + name.text);
    }
    this.guardCode.set(name.text, 'const ' + name.text + ' = ' + expression + ';');
    return name.text;
  }

  private pairBinding(node: ts.BindingName, at: ts.Node): string {
    if (!ts.isArrayBindingPattern(node) || node.elements.length !== 2) {
      return this.fail(at, 'Expected an ordered tuple binding');
    }
    const [label, pattern] = node.elements;
    if (!label || (!ts.isOmittedExpression(label) &&
        (!ts.isBindingElement(label) || !ts.isIdentifier(label.name) ||
          label.propertyName || label.initializer || label.dotDotDotToken)) ||
        !pattern || !ts.isBindingElement(pattern) || !ts.isIdentifier(pattern.name) ||
        pattern.propertyName || pattern.initializer || pattern.dotDotDotToken) {
      return this.fail(at, 'Unsupported pattern binding');
    }
    return pattern.name.text;
  }

  private capture(statement: ts.Statement, scope: Scope): void {
    if (ts.isVariableStatement(statement)) {
      const constant = (statement.declarationList.flags & ts.NodeFlags.Const) !== 0;
      if (!(statement.declarationList.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const))) {
        this.fail(statement, 'Expected a local capture binding');
      }
      for (const { name, initializer } of statement.declarationList.declarations) {
        if (!ts.isIdentifier(name) || witnessBindings.has(name.text) || scope.locals.has(name.text) ||
            scope.captures.has(name.text) || scope.labels.has(name.text)) this.fail(name, 'Unsupported capture binding');
        const collector = constant && initializer && ts.isConditionalExpression(initializer) &&
          named(initializer.condition, 'witness') && ts.isArrayLiteralExpression(initializer.whenTrue) &&
          initializer.whenTrue.elements.length === 0 && named(initializer.whenFalse, 'undefined');
        if (initializer && !named(initializer, 'undefined') && !ts.isNumericLiteral(initializer) &&
            !(ts.isIdentifier(initializer) && scope.captures.get(initializer.text) === 'state') &&
            !(ts.isPrefixUnaryExpression(initializer) && initializer.operator === ts.SyntaxKind.MinusToken &&
              ts.isNumericLiteral(initializer.operand)) && !collector) {
          this.fail(initializer, 'Capture initializer must be witness-only');
        }
        scope.captures.set(name.text, collector ? 'collector' : 'state');
      }
      return;
    }
    if (ts.isExpressionStatement(statement) && ts.isBinaryExpression(statement.expression) &&
        statement.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(statement.expression.left) && scope.captures.get(statement.expression.left.text) === 'state' &&
        named(statement.expression.right, 'undefined')) return;
    if (ts.isIfStatement(statement) && !statement.elseStatement) {
      const dependsOnWitness = (node: ts.Expression): boolean => named(node, 'witness') ||
        (ts.isIdentifier(node) && scope.captures.get(node.text) === 'collector') ||
        (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken &&
          dependsOnWitness(node.left) && dependsOnWitness(node.right));
      if (!dependsOnWitness(statement.expression)) this.fail(statement.expression, 'Capture guard must depend on the witness');
      this.checkCaptureEffects(statement.thenStatement, scope, false);
      return;
    }
    this.fail(statement, 'Unsupported capture statement');
  }

  /** The removable block may only read decision state and write local evidence. */
  private checkCaptureEffects(root: ts.Node, scope: Scope, labelOnly: boolean): void {
    const check = (node: ts.Node, sets: ReadonlyMap<string, ts.VariableDeclaration>): void => {
      if (ts.isTypeNode(node)) return;
      if (ts.isBlock(node)) {
        const blockSets = new Map(sets);
        for (const statement of node.statements) {
          if (!labelOnly && ts.isVariableStatement(statement) && (statement.declarationList.flags & ts.NodeFlags.Const)) {
            for (const declaration of statement.declarationList.declarations) {
              const { name, initializer } = declaration;
              if (ts.isIdentifier(name) && initializer && ts.isNewExpression(initializer) &&
                  named(initializer.expression, 'Set') && initializer.arguments?.length === 0 &&
                  !this.constants.has('Set') && !this.functions.has('Set') && !scope.locals.has('Set') &&
                  !scope.captures.has('Set') && !scope.labels.has('Set')) {
                if (blockSets.has(name.text)) this.fail(name, 'Capture cannot shadow an evidence set');
                blockSets.set(name.text, declaration);
              }
            }
          }
          check(statement, blockSets);
        }
        return;
      }
      if ((!labelOnly && ts.isReturnStatement(node)) || ts.isBreakOrContinueStatement(node) || ts.isThrowStatement(node)) {
        this.fail(node, 'Capture statement changes matcher control flow');
      }
      if (ts.isForOfStatement(node)) {
        const { initializer } = node;
        if (node.awaitModifier || !ts.isVariableDeclarationList(initializer) ||
            !(initializer.flags & ts.NodeFlags.Const) || initializer.declarations.length !== 1 ||
            initializer.declarations[0]?.initializer) this.fail(initializer, 'Capture for-of must declare one local const');
      }
      if (ts.isVariableDeclaration(node) || ts.isBindingElement(node)) {
        if (ts.isIdentifier(node.name) && (witnessBindings.has(node.name.text) || scope.captures.has(node.name.text) ||
            scope.locals.has(node.name.text) || scope.labels.has(node.name.text) ||
            markerImports.has(node.name.text) || this.constants.has(node.name.text) || this.functions.has(node.name.text) ||
            sets.has(node.name.text) && sets.get(node.name.text) !== node)) {
          this.fail(node, 'Capture cannot shadow matcher or witness bindings');
        }
      }
      if (ts.isBinaryExpression(node) && this.assignmentOperator(node.operatorToken.kind)) {
        if (labelOnly || !ts.isIdentifier(node.left) || scope.captures.get(node.left.text) !== 'state') {
          this.fail(node, 'Capture writes outside witness state');
        }
      }
      if (ts.isDeleteExpression(node) ||
          ((ts.isPostfixUnaryExpression(node) || ts.isPrefixUnaryExpression(node)) &&
            (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken))) {
        this.fail(node, 'Unsupported capture mutation');
      }
      if (ts.isNewExpression(node) &&
          (labelOnly || !ts.isVariableDeclaration(node.parent) || node.parent.initializer !== node ||
            !ts.isIdentifier(node.parent.name) || sets.get(node.parent.name.text) !== node.parent ||
            !named(node.expression, 'Set') || node.arguments?.length !== 0)) this.fail(node, 'Unsupported capture allocation');
      if (ts.isCallExpression(node)) this.checkCaptureCall(node, scope, sets, labelOnly);
      if (ts.isRegularExpressionLiteral(node)) this.regex(node);
      if (ts.isArrowFunction(node)) {
        this.checkLabel(node);
        return;
      }
      if (ts.isTaggedTemplateExpression(node) || ts.isAwaitExpression(node) || ts.isYieldExpression(node) ||
          ts.isSpreadElement(node) || ts.isSpreadAssignment(node) || ts.isFunctionDeclaration(node) ||
          ts.isFunctionExpression(node) || ts.isClassLike(node) || ts.isAccessor(node) ||
          ts.isMethodDeclaration(node) || ts.isForInStatement(node)) {
        this.fail(node, 'Unsupported executable capture syntax');
      }
      ts.forEachChild(node, (child) => check(child, sets));
    };
    check(root, new Map());
  }

  private assignmentOperator(kind: ts.SyntaxKind): boolean {
    return kind >= ts.SyntaxKind.FirstAssignment && kind <= ts.SyntaxKind.LastAssignment;
  }

  private checkCaptureCall(
    call: ts.CallExpression, scope: Scope, sets: ReadonlyMap<string, ts.VariableDeclaration>, labelOnly: boolean,
  ): void {
    const target = call.expression;
    if (ts.isPropertyAccessExpression(target)) {
      const { name, expression } = target;
      const identifier = ts.isIdentifier(expression) && expression.text;
      if (['charAt', 'trimEnd', 'trimStart', 'startsWith', 'slice', 'split'].includes(name.text)) return;
      if (!labelOnly && name.text === 'exec' && identifier && this.capturePattern(identifier, expression, scope)) return;
      if (!labelOnly && identifier && (name.text === 'push' && scope.captures.get(identifier) === 'collector' ||
          (name.text === 'add' || name.text === 'has') && sets.has(identifier) && !scope.locals.has(identifier))) return;
    } else if (!labelOnly && ts.isIdentifier(target)) {
      const name = target.text;
      if (name === 'witness' && call.arguments.length === 4 || scope.labels.has(name) && call.arguments.length === 1) return;
      if (name === 'reportSampleLine' || name === 'matchesPattern') {
        this.canonicalMarkerImport(name, call, scope);
        if (call.arguments.length === 4 && named(call.arguments[3], 'witness')) {
          if (name === 'reportSampleLine') return;
          const pattern = call.arguments[1];
          if (pattern && (ts.isRegularExpressionLiteral(pattern) ||
              ts.isIdentifier(pattern) && this.capturePattern(pattern.text, pattern, scope))) {
            this.patternLabel(call.arguments[2], call, scope);
            return;
          }
        }
      }
      if (name === 'reportBlockLine' || name === 'reportBraceLine') {
        if (scope.locals.has(name) || scope.captures.has(name) || scope.labels.has(name)) {
          this.fail(call, 'Capture reporter is shadowed');
        }
        this.checkCaptureReporter(name, call);
        const pattern = call.arguments[2];
        if (call.arguments.length === 4 && named(call.arguments[3], 'witness') && pattern) {
          if (ts.isArrayLiteralExpression(pattern)) {
            const value = this.patternTuple(pattern, call);
            if (ts.isRegularExpressionLiteral(value) ||
                ts.isIdentifier(value) && this.capturePattern(value.text, value, scope)) return;
          }
          if (ts.isIdentifier(pattern) && scope.locals.get(pattern.text)?.type === 'DetectionPattern') return;
        }
      }
    }
    this.fail(call, 'Unsupported capture call');
  }

  private capturePattern(name: string, at: ts.Node, scope: Scope): boolean {
    const binding = scope.locals.get(name);
    if (binding) return binding.type === 'RegExp';
    const initializer = this.constants.get(name)?.initializer;
    if (!initializer || !ts.isRegularExpressionLiteral(initializer)) return false;
    this.regex(initializer);
    return !scope.captures.has(name) || this.fail(at, 'Capture pattern shadows a module regex');
  }

  private checkCaptureReporter(name: string, at: ts.Node): void {
    if (this.captureReporters.has(name)) return;
    if (this.activeReporters.has(name)) this.fail(at, 'Recursive capture reporter');
    const helper = this.functions.get(name);
    const [lines, index, tuple, witness] = helper?.parameters ?? [];
    if (!helper?.body || helper.parameters.length !== 4 || !lines || !ts.isIdentifier(lines.name) ||
        !index || !ts.isIdentifier(index.name) || !tuple || !ts.isArrayBindingPattern(tuple.name) ||
        tuple.type?.getText(this.source) !== 'DetectionPattern' || !witness || !named(witness.name, 'witness') ||
        helper.parameters.some(({ initializer, dotDotDotToken }) => initializer || dotDotDotToken)) {
      this.fail(at, 'Unsupported capture reporter declaration');
    }
    const pattern = this.pairBinding(tuple.name, tuple);
    const label = tuple.name.elements[0];
    if (!label || !ts.isBindingElement(label) || !ts.isIdentifier(label.name)) this.fail(tuple, 'Unsupported capture reporter label');
    this.activeReporters.add(name);
    const scope = this.scope([
      [lines.name.text, { value: lines.name.text, type: 'readonly string[]' }],
      [index.name.text, { value: index.name.text, type: 'number' }],
      [pattern, { value: pattern, type: 'RegExp' }],
    ], false);
    this.checkCaptureEffects(helper.body, { ...scope, labels: new Set([label.name.text]) }, false);
    this.activeReporters.delete(name);
    this.captureReporters.add(name);
  }

  private checkLabel(label: ts.ArrowFunction | ts.FunctionDeclaration): void {
    if (this.checkedLabels.has(label)) return;
    const parameter = label.parameters[0];
    if (!label.body || label.modifiers?.length || label.parameters.length !== 1 || !parameter ||
        !ts.isIdentifier(parameter.name) || parameter.initializer || parameter.dotDotDotToken) {
      this.fail(label, 'Unsupported pattern label callback');
    }
    this.checkedLabels.add(label);
    this.checkCaptureEffects(label.body, this.scope([], false), true);
  }

  private patternTuple(node: ts.Node | undefined, at: ts.Node): ts.Expression {
    const pattern = this.tuple(node, at);
    if (!node || !ts.isArrayLiteralExpression(node)) return this.fail(at, 'Expected a literal pattern tuple');
    this.patternLabel(node.elements[0], at);
    return pattern;
  }

  private patternLabel(label: ts.Expression | undefined, at: ts.Node, scope?: Scope): void {
    if (label && (ts.isStringLiteral(label) || ts.isIdentifier(label) && scope?.labels.has(label.text))) return;
    if (label && ts.isIdentifier(label) && (scope?.locals.has(label.text) || scope?.captures.has(label.text))) {
      this.fail(label, 'Pattern label is shadowed');
    }
    const callback = label && ts.isIdentifier(label) ? this.functions.get(label.text) : label;
    if (callback && (ts.isArrowFunction(callback) || ts.isFunctionDeclaration(callback))) {
      this.checkLabel(callback);
      return;
    }
    return this.fail(label ?? at, 'Unsupported pattern label');
  }

  private replace<T extends ts.Node>(node: T, changes: readonly (readonly [ts.Node, string])[]): string {
    const start = node.getStart(this.source);
    let source = node.getText(this.source);
    for (const [child, replacement] of [...changes].sort(([left], [right]) => right.pos - left.pos)) {
      source = source.slice(0, child.getStart(this.source) - start) + replacement + source.slice(child.end - start);
    }
    return source;
  }

  private expression(node: ts.Expression, scope: Scope, statefulAllowed = false): string {
    const compile = (value: ts.Expression) => this.expression(value, scope);
    if (ts.isIdentifier(node)) return this.binding(node, scope);
    if (ts.isRegularExpressionLiteral(node)) return this.regex(node, statefulAllowed);
    if (ts.isNumericLiteral(node) || ts.isStringLiteral(node) || (ts.isArrayLiteralExpression(node) && !node.elements.length) ||
        node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword) {
      return node.getText(this.source);
    }
    if (ts.isParenthesizedExpression(node) || ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) {
      const operand = ts.isParenthesizedExpression(node) ? node.expression : node.operand;
      if (!ts.isParenthesizedExpression(node) &&
          (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)) {
        this.ordinaryMutation(operand, scope);
      }
      return this.replace(node, [[operand, compile(operand)]]);
    }
    if (ts.isBinaryExpression(node)) {
      if (this.assignmentOperator(node.operatorToken.kind)) this.ordinaryMutation(node.left, scope);
      return this.replace(node, [[node.left, compile(node.left)], [node.right, compile(node.right)]]);
    }
    if (ts.isPropertyAccessExpression(node) && node.name.text === 'length') {
      return this.replace(node, [[node.expression, compile(node.expression)]]);
    }
    if (ts.isElementAccessExpression(node)) {
      const value = this.bindingFor(node.expression, scope);
      if (value?.type === 'DetectionPattern' && node.argumentExpression.getText(this.source) === '1') {
        return value.value + (node.questionDotToken ? '?.' : '');
      }
      return this.replace(node, [[node.expression, compile(node.expression)], [node.argumentExpression, compile(node.argumentExpression)]]);
    }
    if (ts.isCallExpression(node)) return this.call(node, scope);
    return this.fail(node, 'Unsupported ordinary expression ' + ts.SyntaxKind[node.kind]);
  }

  private bindingFor(node: ts.Expression, scope: Scope): Binding | undefined {
    return ts.isIdentifier(node) ? scope.locals.get(node.text) : undefined;
  }

  private ordinaryMutation(node: ts.Expression, scope: Scope): void {
    if (!ts.isIdentifier(node) || !scope.locals.has(node.text) || scope.captures.has(node.text)) {
      this.fail(node, 'Ordinary matcher may only write a local binding');
    }
  }

  private call(call: ts.CallExpression, scope: Scope): string {
    if (call.questionDotToken) return this.fail(call, 'Unsupported optional call');
    const target = call.expression;
    const args = [...call.arguments];
    if (ts.isIdentifier(target)) {
      const witness = args.pop();
      if (target.text === 'matchesPattern') {
        this.canonicalMarkerImport('matchesPattern', call, scope);
        const [text, pattern, label] = args;
        const region = named(witness, 'witness') ? undefined : witness;
        if (!text || !pattern || !label ||
            !(named(witness, 'witness') && args.length === 3 ||
              region && ts.isStringLiteral(region) && named(args[3], 'witness') && args.length === 4)) {
          return this.fail(call, 'Unsupported matchesPattern call');
        }
        this.patternLabel(label, call, scope);
        return this.expression(pattern, scope) + '.test(' + this.expression(text, scope) + ')';
      }
      const helper = this.functions.get(target.text);
      if (!helper || !this.tagged(helper, 'ordinary-helper') || !named(witness, 'witness') ||
          scope.locals.has(target.text) || scope.captures.has(target.text) || scope.labels.has(target.text)) {
        return this.fail(call, 'Unsupported ordinary helper ' + target.text);
      }
      const roles = this.helper(target.text, helper);
      if (roles.length !== args.length) return this.fail(call, 'Ordinary helper argument count changed');
      return target.text + '(' + args.map((arg) => this.expression(arg, scope)).join(', ') + ')';
    }
    if (!ts.isPropertyAccessExpression(target)) return this.fail(call, 'Unsupported call target');
    const method = target.name.text;
    const receiver = this.expression(target.expression, scope);
    const access = receiver.endsWith('?.') ? '' : target.questionDotToken ? '?.' : '.';
    if (method === 'find' || method === 'some') {
      const test = args[0];
      if (args.length !== 1 || !test || !ts.isArrowFunction(test) || ts.isBlock(test.body) ||
          test.parameters.length !== 1 || !test.parameters[0]) return this.fail(call, 'Expected a single pattern callback');
      const parameter = test.parameters[0].name;
      const declaration = ts.isIdentifier(target.expression) && this.constants.get(target.expression.text);
      const tuples = declaration && this.tagged(declaration.parent.parent, 'ordinary-pattern-list');
      if (tuples && (!ts.isArrayBindingPattern(parameter) || parameter.elements[0]?.kind !== ts.SyntaxKind.OmittedExpression)) {
        this.fail(test, 'Ordinary pattern callback cannot bind the label');
      }
      const name = tuples ? this.pairBinding(parameter, test) : ts.isIdentifier(parameter) && parameter.text;
      if (!name) return this.fail(test, 'Unsupported pattern callback binding');
      const nested = this.scope(scope.locals, scope.inlineRegexes);
      nested.locals.set(name, { value: name, type: 'RegExp' });
      return receiver + access + method + '((' + name + ') => ' + this.expression(test.body, nested) + ')';
    }
    if (!['exec', 'test', 'match', 'trim', 'trimStart', 'endsWith'].includes(method)) {
      return this.fail(call, 'Unsupported ordinary method ' + method);
    }
    return receiver + access + method +
      '(' + args.map((arg) => this.expression(arg, scope, method === 'match')).join(', ') + ')';
  }

  private bindingSignature(predicate: Predicate): [string, Binding][] {
    const bindings: [string, Binding][] = [];
    const parameters = [...predicate.parameters];
    const witness = parameters.pop();
    if (!witness || !named(witness.name, 'witness') || witness.initializer || witness.dotDotDotToken) {
      return this.fail(predicate, 'Expected an optional final witness parameter');
    }
    for (const parameter of parameters) {
      if (parameter.initializer || parameter.dotDotDotToken) this.fail(parameter, 'Unsupported helper parameter');
      if (ts.isObjectBindingPattern(parameter.name)) {
        for (const item of parameter.name.elements) {
          const type = ts.isIdentifier(item.name) && inputTypes.get(item.name.text);
          if (!type || !ts.isIdentifier(item.name) || item.propertyName || item.initializer || item.dotDotDotToken) {
            this.fail(item, 'Unsupported bounded input role');
          }
          bindings.push([item.name.text, { value: item.name.text, type }]);
        }
      } else {
        const type = parameter.type?.getText(this.source);
        if (!ts.isIdentifier(parameter.name) || (type !== 'DetectionPattern' && type !== 'readonly string[]')) {
          this.fail(parameter, 'Unsupported bounded helper parameter');
        }
        bindings.push([parameter.name.text, { value: parameter.name.text, type }]);
      }
    }
    return bindings;
  }

  private condition(predicate: Predicate, scope: Scope): string | undefined {
    const body = predicate.body;
    if (!body) return this.fail(predicate, 'Missing ordinary predicate body');
    if (!ts.isBlock(body)) return this.expression(body, scope);
    const first = body.statements[0];
    if (first && this.tagged(first, 'ordinary-return')) {
      if (!ts.isIfStatement(first) || first.elseStatement || !ts.isPrefixUnaryExpression(first.expression) ||
          first.expression.operator !== ts.SyntaxKind.ExclamationToken || !named(first.expression.operand, 'witness') ||
          !ts.isReturnStatement(first.thenStatement) || !first.thenStatement.expression) {
        return this.fail(first, 'Expected an ordinary return guarded by !witness');
      }
      return this.expression(first.thenStatement.expression, scope);
    }
    const statements = body.statements.filter((statement) => !this.tagged(statement, 'capture'));
    for (const statement of body.statements) {
      if (this.tagged(statement, 'capture')) this.capture(statement, scope);
    }
    if (statements.length === 1 && first && ts.isReturnStatement(first) && first.expression) {
      return this.expression(first.expression, scope);
    }
    if (statements.length === 2 && first && ts.isIfStatement(first) && !first.elseStatement &&
        booleanReturn(first.thenStatement, ts.SyntaxKind.FalseKeyword) &&
        booleanReturn(statements[1], ts.SyntaxKind.TrueKeyword)) {
      return '!(' + this.expression(first.expression, scope) + ')';
    }
    return undefined;
  }

  private statements(block: ts.Block, scope: Scope): string {
    const nested = { ...scope, locals: new Map(scope.locals), captures: new Map(scope.captures) };
    return block.statements.map((statement) => this.statement(statement, nested)).filter(Boolean).join('\n');
  }

  private variable(list: ts.VariableDeclarationList, scope: Scope): string {
    if (!(list.flags & (ts.NodeFlags.Const | ts.NodeFlags.Let))) this.fail(list, 'Expected a let or const binding');
    const kind = list.flags & ts.NodeFlags.Const ? 'const' : 'let';
    return kind + ' ' + list.declarations.map((declaration) => {
      const { initializer } = declaration;
      if (!initializer) return this.fail(declaration, 'Expected an ordinary initializer');
      const pair = this.bindingFor(initializer, scope)?.type === 'DetectionPattern';
      const name = ts.isIdentifier(declaration.name) ? declaration.name.text
        : pair && this.pairBinding(declaration.name, declaration);
      if (!name) return this.fail(declaration, 'Unsupported ordinary binding declaration');
      if (witnessBindings.has(name) || scope.captures.has(name) || scope.labels.has(name)) {
        this.fail(declaration, 'Ordinary declaration shadows a witness binding');
      }
      const value = this.expression(initializer, scope);
      scope.locals.set(name, { value: name, type: pair ? 'RegExp' : '' });
      return name + ' = ' + value;
    }).join(', ');
  }

  private statement(statement: ts.Statement, scope: Scope): string {
    const compile = (value: ts.Expression) => this.expression(value, scope);
    const nested = (value: ts.Statement) => this.statement(value, scope);
    if (this.tagged(statement, 'capture')) {
      this.capture(statement, scope);
      return '';
    }
    if (ts.isBlock(statement)) return '{\n' + indent(this.statements(statement, scope)) + '\n}';
    if (ts.isVariableStatement(statement)) return this.variable(statement.declarationList, scope) + ';';
    if (ts.isReturnStatement(statement) && statement.expression) return 'return ' + compile(statement.expression) + ';';
    if (ts.isExpressionStatement(statement)) return compile(statement.expression) + ';';
    if (ts.isContinueStatement(statement) && !statement.label) return 'continue;';
    if (ts.isIfStatement(statement)) {
      let code = 'if (' + compile(statement.expression) + ') ' + nested(statement.thenStatement);
      if (statement.elseStatement) code += ' else ' + nested(statement.elseStatement);
      return code;
    }
    if (ts.isForStatement(statement) && statement.initializer && ts.isVariableDeclarationList(statement.initializer) &&
        statement.condition && statement.incrementor) {
      const loop = { ...scope, locals: new Map(scope.locals) };
      return 'for (' + this.variable(statement.initializer, loop) + '; ' +
        this.expression(statement.condition, loop) + '; ' + this.expression(statement.incrementor, loop) + ') ' +
        this.statement(statement.statement, loop);
    }
    if (ts.isForOfStatement(statement)) return this.lineLoop(statement, scope);
    return this.fail(statement, 'Unsupported ordinary statement ' + ts.SyntaxKind[statement.kind]);
  }

  private lineLoop(loop: ts.ForOfStatement, scope: Scope): string {
    const list = loop.initializer;
    const name = ts.isVariableDeclarationList(list) && (list.flags & ts.NodeFlags.Const) &&
      list.declarations.length === 1 && list.declarations[0]?.name;
    const lines = loop.expression;
    if (!name || loop.awaitModifier || !ts.isBlock(loop.statement)) return this.fail(loop, 'Expected a bounded line loop');
    const nested = { ...scope, locals: new Map(scope.locals) };
    if (ts.isIdentifier(name) && named(lines, 'lines')) {
      if (witnessBindings.has(name.text) || scope.captures.has(name.text)) this.fail(name, 'Line binding shadows witness state');
      nested.locals.set(name.text, { value: name.text, type: 'string' });
      return 'for (const ' + name.text + ' of lines) ' + this.statement(loop.statement, nested);
    }
    if (ts.isArrayBindingPattern(name) && ts.isCallExpression(lines) && lines.arguments.length === 0 &&
        ts.isPropertyAccessExpression(lines.expression) && named(lines.expression.expression, 'lines') &&
        lines.expression.name.text === 'entries' && name.elements.length === 2) {
      const [index, line] = name.elements;
      if (index && ts.isBindingElement(index) && ts.isIdentifier(index.name) &&
          line && ts.isBindingElement(line) && ts.isIdentifier(line.name) && !index.initializer && !line.initializer) {
        for (const binding of [index.name, line.name]) {
          if (witnessBindings.has(binding.text) || scope.captures.has(binding.text)) this.fail(binding, 'Line binding shadows witness state');
        }
        nested.locals.set(index.name.text, { value: index.name.text, type: 'number' });
        nested.locals.set(line.name.text, { value: line.name.text, type: 'string' });
        // These private stages receive the dense array from sample.split('\n').
        return `for (let ${index.name.text} = 0; ${index.name.text} < lines.length; ${index.name.text}++) {\n` +
          indent(`const ${line.name.text} = lines[${index.name.text}]!;\n` + this.statements(loop.statement, nested)) + '\n}';
      }
    }
    return this.fail(loop, 'Unsupported bounded line iteration');
  }

  private parameters(bindings: Iterable<readonly [string, Binding]>): string {
    return [...bindings].map(([name, { type }]) => name + ': ' + (type === 'DetectionPattern' ? 'RegExp' : type)).join(', ');
  }

  private helper(name: string, predicate: Predicate): string[] {
    const bindings = this.bindingSignature(predicate);
    if (!this.guardCode.has(name)) {
      if (this.activeHelpers.has(name)) this.fail(predicate, 'Recursive ordinary helper ' + name);
      const body = predicate.body;
      if (!body || !ts.isBlock(body)) return this.fail(predicate, 'Expected a bounded helper body');
      this.activeHelpers.add(name);
      const code = this.statements(body, this.scope(bindings, false));
      this.activeHelpers.delete(name);
      this.guardCode.set(name, `function ${name}(${this.parameters(bindings)}): boolean {\n${indent(code)}\n}`);
    }
    return bindings.map(([name]) => name);
  }

  private objectMatch(property: ts.ObjectLiteralElementLike, rank: number): Pick<Guard, 'condition' | 'roles'> {
    const matches = ts.isMethodDeclaration(property) ? property
      : ts.isPropertyAssignment(property) ? property.initializer : undefined;
    if (matches && ts.isIdentifier(matches)) {
      const declaration = this.functions.get(matches.text);
      if (!declaration || !this.tagged(declaration, 'ordinary-helper')) {
        return this.fail(matches, 'Expected an explicitly declared ordinary helper');
      }
      const roles = this.helper(matches.text, declaration);
      return { condition: matches.text + '(' + roles.join(', ') + ')', roles };
    }
    if (!matches || !(ts.isMethodDeclaration(matches) || ts.isArrowFunction(matches))) {
      return this.fail(property, 'Unsupported matcher syntax');
    }
    const bindings = this.bindingSignature(matches);
    const roles = bindings.map(([name]) => name);
    const condition = this.condition(matches, this.scope(bindings, roles.length === 1 && roles[0] !== 'lines'));
    if (condition !== undefined) return { condition, roles };
    const name = 'matchRank' + rank;
    this.helper(name, matches);
    return { condition: name + '(' + roles.join(', ') + ')', roles };
  }

  private factoryMatch(name: string, node: ts.CallExpression, rank: number): Pick<Guard, 'condition' | 'roles'> {
    const declaration = this.functions.get(name);
    const returned = declaration?.body?.statements[0];
    if (!declaration || declaration.parameters.some(({ initializer, dotDotDotToken }) => initializer || dotDotDotToken) ||
        declaration.body?.statements.length !== 1 || !returned || !ts.isReturnStatement(returned) ||
        !returned.expression || !ts.isObjectLiteralExpression(returned.expression)) {
      return this.fail(node, 'Unsupported pattern factory body');
    }
    const properties = this.properties(returned.expression, ['id', 'vendorId', 'weight', 'matches']);
    const { id, vendorId, weight, matches } = Object.fromEntries(properties);
    if (!id || !ts.isShorthandPropertyAssignment(id) || !named(declaration.parameters[0]?.name, id.name.text) ||
        !vendorId || !ts.isShorthandPropertyAssignment(vendorId) || !named(vendorId.name, 'vendorId') ||
        !weight || !ts.isPropertyAssignment(weight) || !ts.isCallExpression(weight.initializer) ||
        !named(weight.initializer.expression, 'compatibilityWeight') || weight.initializer.arguments.length !== 1 ||
        !declaration.parameters[1] || !ts.isIdentifier(declaration.parameters[1].name) ||
        !named(weight.initializer.arguments[0], declaration.parameters[1].name.text) ||
        !matches || !ts.isMethodDeclaration(matches)) {
      return this.fail(returned, 'Pattern factory must forward the ID, vendor and rank');
    }
    this.canonicalMarkerImport('compatibilityWeight', returned);
    this.vendor(vendorId.name, vendorId);
    const patternArgs = [...node.arguments].slice(2).map((arg) => this.pattern(this.patternTuple(arg, node)));
    const parameters = declaration.parameters.slice(2);
    if (patternArgs.length > parameters.length ||
        patternArgs.length < parameters.filter((parameter) => !parameter.questionToken).length) {
      return this.fail(node, 'Pattern factory arguments changed');
    }
    const bindings = this.bindingSignature(matches);
    const roles = bindings.map(([role]) => role);
    const labels = new Set<string>();
    const patterns: [string, Binding][] = parameters.map((parameter, index) => {
      const { name: binding, questionToken } = parameter;
      if (ts.isIdentifier(binding)) {
        if (parameter.type?.getText(this.source) !== 'DetectionPattern' || markerImports.has(binding.text) ||
            witnessBindings.has(binding.text)) this.fail(parameter, 'Expected a pattern tuple parameter');
        return [binding.text, { value: binding.text, type: 'DetectionPattern' }];
      }
      const key = this.pairBinding(binding, parameter);
      const label = ts.isArrayBindingPattern(binding) ? binding.elements[0] : undefined;
      if (label && ts.isBindingElement(label) && ts.isIdentifier(label.name)) labels.add(label.name.text);
      if (markerImports.has(key) || witnessBindings.has(key) ||
          [...labels].some((name) => markerImports.has(name) || witnessBindings.has(name))) {
        this.fail(parameter, 'Pattern tuple shadows a compiler binding');
      }
      return [key, { value: patternArgs[index] ?? key, type: questionToken ? 'RegExp | undefined' : 'RegExp' }];
    });
    if (name === 'pairedSampleMarker') {
      const condition = this.condition(matches, { ...this.scope([...bindings, ...patterns], true), labels });
      if (condition !== undefined) return { condition, roles };
      return this.fail(matches, 'Expected an inline paired sample predicate');
    }
    if (!this.guardCode.has(name)) {
      const body = matches.body;
      if (!body) return this.fail(matches, 'Missing bounded factory predicate');
      const raw = patterns.map(([key, binding]): [string, Binding] => [key, { ...binding, value: key }]);
      const argumentsText = raw.map(([key], index) => key + (parameters[index]?.questionToken ? '?' : '') + ': RegExp').join(', ');
      const code = this.statements(body, { ...this.scope([...bindings, ...raw], false), labels });
      this.guardCode.set(name, `function ${name}(${argumentsText}) {\n` +
        indent(`return (${this.parameters(bindings)}): boolean => {\n${indent(code)}\n};`) + '\n}');
    }
    const instance = 'matchRank' + rank;
    this.guardCode.set(instance, 'const ' + instance + ' = ' + name + '(' + patternArgs.join(', ') + ');');
    return { condition: instance + '(' + roles.join(', ') + ')', roles };
  }

  guards(onGuard: (guard: Guard, at: ts.Node) => void): void {
    for (const entry of this.exportRows().elements) {
      this.rowContext = '';
      if (ts.isCallExpression(entry) && ts.isIdentifier(entry.expression)) {
        const args = entry.arguments;
        const name = entry.expression.text;
        const id = this.literal(args[0], entry);
        this.rowContext = ' [' + id + ']';
        if (id.startsWith('gate/') || !id.includes('/')) this.fail(entry, 'Reserved row ID ' + id);
        const rank = this.rank(args[name === 'sampleMarker' ? 2 : 1], entry);
        this.rowContext = ' [' + id + ', rank ' + rank + ']';
        let match: Pick<Guard, 'condition' | 'roles'>;
        if (name === 'sampleMarker' && args.length > 3) {
          this.vendor(args[1], entry);
          this.canonicalMarkerImport(name, entry);
          match = { roles: ['sample'], condition: [...args].slice(3).map((pattern) => ts.isSpreadElement(pattern)
            ? this.sharedList(pattern) + '.some((pattern) => pattern.test(sample))'
            : this.pattern(this.patternTuple(pattern, entry)) + '.test(sample)').join(' || ') };
        } else if (patternFactories.has(name)) {
          match = this.factoryMatch(name, entry, rank);
        } else {
          return this.fail(entry, 'Unsupported row factory ' + name);
        }
        onGuard({ id, rank, schema: this.schema, ...match }, entry);
      } else if (ts.isObjectLiteralExpression(entry)) {
        const properties = this.properties(entry, ['id', 'vendorId', 'weight', 'matches']);
        const { id: idNode, vendorId, weight, matches } = Object.fromEntries(properties);
        if (!idNode || !ts.isPropertyAssignment(idNode) || !vendorId || !weight || !ts.isPropertyAssignment(weight) ||
            !ts.isCallExpression(weight.initializer) || !named(weight.initializer.expression, 'compatibilityWeight') ||
            weight.initializer.arguments.length !== 1 || !matches) this.fail(entry, 'Unsupported literal marker');
        const id = this.literal(idNode.initializer, idNode);
        this.rowContext = ' [' + id + ']';
        if (id.startsWith('gate/') || !id.includes('/')) this.fail(entry, 'Reserved row ID ' + id);
        const rank = this.rank(weight.initializer.arguments[0], weight);
        this.rowContext = ' [' + id + ', rank ' + rank + ']';
        this.canonicalMarkerImport('compatibilityWeight', weight);
        if (!ts.isPropertyAssignment(vendorId) &&
            !(ts.isShorthandPropertyAssignment(vendorId) && !vendorId.objectAssignmentInitializer)) {
          this.fail(vendorId, 'Expected a literal vendorId assignment or shorthand');
        }
        this.vendor(ts.isPropertyAssignment(vendorId) ? vendorId.initializer : vendorId.name, vendorId);
        onGuard({ id, rank, schema: this.schema, ...this.objectMatch(matches, rank) }, entry);
      } else {
        this.fail(entry, 'Unsupported row declaration');
      }
    }
  }
}

const stages = [
  { name: 'leading', start: 2, end: 2, roles: ['sample'] },
  { name: 'footer', start: 3, end: 3, roles: ['footer'] },
  { name: 'beforeShared', start: 4, end: 58, roles: ['sample', 'lines'] },
  { name: 'afterShared', start: 60, end: 166, roles: ['sample', 'lines'] },
] as const;

function renderStage(stage: (typeof stages)[number], guards: ReadonlyMap<number, Guard>): string {
  const runs: { schema: string; conditions: string[] }[] = [];
  for (let rank = stage.start; rank <= stage.end; rank++) {
    const guard = guards.get(rank);
    if (!guard) throw new Error('Missing fixed rank ' + rank);
    const run = runs.at(-1);
    if (run?.schema === guard.schema) run.conditions.push(guard.condition);
    else runs.push({ schema: guard.schema, conditions: [guard.condition] });
  }
  const params = stage.roles.map((role) => role + ': ' + inputTypes.get(role)).join(', ');
  const lines = runs.map(({ schema, conditions }) =>
    'if (\n' + indent(conditions.join(' ||\n')) + '\n) return ' + schema + ';');
  return 'export function ' + stage.name + '(' + params + '): VendorSchema | null {\n' +
    indent([...lines, 'return null;'].join('\n')) + '\n}';
}

export function compileOrdinarySelector(directory: string): string {
  const guards = new Map<number, Guard>();
  const ids = new Set<string>();
  const imports = ["import type { VendorSchema } from '../VendorSchema';"];
  const shared = new Set<string>();
  const declarations = new Map<string, string>();
  for (const file of readdirSync(directory).filter((name) => name.endsWith('.markers.ts')).sort()) {
    const stem = file.replace('.markers.ts', '');
    const schema = vendorSchemas.get(stem);
    if (!schema) throw new Error(file + ': unknown vendor schema module');
    const module = new MarkerModule(file, schema, readFileSync(join(directory, file), 'utf8'));
    module.guards((guard, at) => {
      const { id, rank, roles } = guard;
      if (guards.has(rank)) module.fail(at, 'Duplicate rank ' + rank);
      if (ids.has(id)) module.fail(at, 'Duplicate row ID ' + id);
      const stage = stages.find(({ start, end }) => rank >= start && rank <= end);
      if (!stage || roles.some((role) => !(stage.roles as readonly string[]).includes(role))) {
        module.fail(at, 'Unsupported input role at fixed rank ' + rank);
      }
      guards.set(rank, guard);
      ids.add(id);
    });
    imports.push(`import { ${schema} } from './${stem}';`);
    for (const name of module.importedPatterns) shared.add(name);
    for (const [name, code] of module.guardCode) {
      if (declarations.has(name)) throw new Error(file + ': duplicate ordinary helper or pattern ' + name);
      declarations.set(name, code);
    }
  }
  for (const [name, path] of sharedPatterns) {
    if (shared.has(name)) imports.push(`import { ${name} } from '${path}';`);
  }
  return [
    '// Generated by scripts/generate-vendor-selector.ts from the vendor marker modules.',
    '// Edit the marker declarations and regenerate this file.',
    imports.join('\n'),
    ...declarations.values(),
    ...stages.map((stage) => renderStage(stage, guards)),
    '',
  ].join('\n\n').trimEnd() + '\n';
}

if (import.meta.main) {
  try {
    const { values } = parseArgs({
      options: { check: { type: 'boolean' }, 'source-directory': { type: 'string' }, output: { type: 'string' } },
    });
    const directory = values['source-directory'] ?? vendorsPath;
    const output = values.output ?? join(directory, artifact);
    const generated = compileOrdinarySelector(directory);
    if (!values.check) writeFileSync(output, generated);
    else if (!existsSync(output) || readFileSync(output, 'utf8') !== generated) {
      const state = existsSync(output) ? 'stale' : 'missing';
      throw new Error(basename(output) + ' is ' + state + '; run bun scripts/generate-vendor-selector.ts');
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
