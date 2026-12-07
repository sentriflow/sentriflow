// packages/core/test/helpers/ast-compare.ts

import type { ConfigNode } from '../../src/types/ConfigNode';

/**
 * Result of comparing two AST trees for structural equivalence.
 */
export interface AstComparisonResult {
  equivalent: boolean;
  differences: AstDifference[];
}

/**
 * Represents a single difference found during AST comparison.
 */
export interface AstDifference {
  path: string;
  field: 'id' | 'type' | 'params' | 'words' | 'blockDepth' | 'childrenCount';
  expected: unknown;
  actual: unknown;
}

/**
 * Compares two AST trees for structural equivalence.
 *
 * Compares: id, type, params, words (text and quoted), blockDepth, children (recursive)
 * Ignores: indent, rawText, loc, source and word offsets (these differ between
 * indented/flat versions, and between a set or XML input and its brace display)
 *
 * @param expected - The expected AST (from indented version)
 * @param actual - The actual AST (from flat version)
 * @param path - Current path in the tree (for error reporting)
 * @returns Comparison result with any differences found
 */
export function compareAstStructure(
  expected: ConfigNode[],
  actual: ConfigNode[],
  path: string = 'root'
): AstComparisonResult {
  const differences: AstDifference[] = [];

  if (expected.length !== actual.length) {
    differences.push({
      path,
      field: 'childrenCount',
      expected: expected.length,
      actual: actual.length,
    });
    return { equivalent: false, differences };
  }

  for (let i = 0; i < expected.length; i++) {
    const exp = expected[i]!;
    const act = actual[i]!;
    const nodePath = `${path}.children[${i}]`;

    // Compare id (trimmed command text)
    if (exp.id !== act.id) {
      differences.push({
        path: nodePath,
        field: 'id',
        expected: exp.id,
        actual: act.id,
      });
    }

    // Compare type
    if (exp.type !== act.type) {
      differences.push({
        path: nodePath,
        field: 'type',
        expected: exp.type,
        actual: act.type,
      });
    }

    // Compare params (deep array comparison)
    if (!arraysEqual(exp.params, act.params)) {
      differences.push({
        path: nodePath,
        field: 'params',
        expected: exp.params,
        actual: act.params,
      });
    }

    // Compare words: what each says and whether it was quoted, not where it is
    const wordsOf = (node: ConfigNode): string => JSON.stringify(node.words.map((w) => [w.text, w.quoted]));
    if (wordsOf(exp) !== wordsOf(act)) {
      differences.push({
        path: nodePath,
        field: 'words',
        expected: exp.words,
        actual: act.words,
      });
    }

    // Compare blockDepth (for sections only)
    if (exp.blockDepth !== act.blockDepth) {
      differences.push({
        path: nodePath,
        field: 'blockDepth',
        expected: exp.blockDepth,
        actual: act.blockDepth,
      });
    }

    // Recursively compare children
    if (exp.children.length > 0 || act.children.length > 0) {
      const childResult = compareAstStructure(exp.children, act.children, nodePath);
      differences.push(...childResult.differences);
    }
  }

  return {
    equivalent: differences.length === 0,
    differences,
  };
}

/**
 * Re-shapes an indentation-format AST the way flattened text (the same lines
 * without indentation) is parsed: without indentation, the parser cannot tell
 * where a section ends, so the commands that follow a section are attached
 * to the most recently opened section that a block ender has not closed.
 *
 * Indented input does not need that guess (a command indented no deeper than
 * a section header is outside it), so the flat and indented ASTs of a fixture
 * pair are equal only after this projection.
 *
 * @param nodes - AST parsed from the indented text (not modified)
 * @param isBlockEnder - The vendor's block ender test (e.g. `exit`)
 */
export function projectFlattened(
  nodes: readonly ConfigNode[],
  isBlockEnder: (id: string) => boolean
): ConfigNode[] {
  const out: ConfigNode[] = [];
  let open: ConfigNode | null = null;

  for (const node of nodes) {
    if (node.type === 'section') {
      const copy: ConfigNode = { ...node, children: projectFlattened(node.children, isBlockEnder) };
      out.push(copy);
      open = openSection(copy, isBlockEnder);
      continue;
    }
    if (node.type === 'virtual_root') {
      const kept = node.children.filter((child) => !attach(child));
      if (kept.length > 0) out.push({ ...node, children: kept });
    } else if (!attach(node)) {
      out.push(node);
    }
  }
  return out;

  // Moves a command into the open section; a block ender closes it instead
  function attach(command: ConfigNode): boolean {
    if (isBlockEnder(command.id)) {
      open = null;
      return false;
    }
    open?.children.push(command);
    return open !== null;
  }
}

/** The deepest section still open at the end of `section`, or null if a block ender closed it. */
function openSection(
  section: ConfigNode,
  isBlockEnder: (id: string) => boolean
): ConfigNode | null {
  const last = section.children.at(-1);
  if (last?.type === 'section') return openSection(last, isBlockEnder) ?? section;
  if (last && isBlockEnder(last.id)) return null;
  return section;
}

/**
 * Deep array equality check for params comparison.
 * Handles null/undefined arrays safely.
 */
function arraysEqual(a: string[] | undefined, b: string[] | undefined): boolean {
  // Handle null/undefined cases
  if (!a && !b) return true;
  if (!a || !b) return false;
  if (a.length !== b.length) return false;
  return a.every((val, idx) => val === b[idx]);
}

/**
 * Counts nodes in an AST by type.
 */
export function countNodes(nodes: ConfigNode[]): { sections: number; commands: number; comments: number } {
  let sections = 0;
  let commands = 0;
  let comments = 0;

  for (const node of nodes) {
    if (node.type === 'section') sections++;
    else if (node.type === 'command') commands++;
    else if (node.type === 'comment') comments++;

    const childCounts = countNodes(node.children);
    sections += childCounts.sections;
    commands += childCounts.commands;
    comments += childCounts.comments;
  }

  return { sections, commands, comments };
}

/**
 * Finds all unique block starter patterns used in an AST.
 * Returns the first parameter of each section node (e.g., "interface", "router").
 */
export function findBlockStarters(nodes: ConfigNode[]): Set<string> {
  const starters = new Set<string>();

  for (const node of nodes) {
    if (node.type === 'section' && node.params.length > 0) {
      // Get the first word(s) that form the block starter
      // e.g., "router bgp" -> "router", "ip access-list" -> "ip access-list"
      const firstParam = node.params[0];
      if (firstParam) {
        starters.add(firstParam);
      }
    }
    // Recursively check children
    const childStarters = findBlockStarters(node.children);
    childStarters.forEach(s => starters.add(s));
  }

  return starters;
}
