// packages/core/src/engine/Runner.ts

import type { ConfigNode } from '../types/ConfigNode';
import type { IRule, RuleResult, Context } from '../types/IRule';
import { toRuleResults } from '../types/IRule';
import { RuleExecutor } from './RuleExecutor';
import { buildCiscoIosSymbolTable } from '../symbols/cisco-ios';
import type { ExecutionOptions } from './RuleExecutor';
import type { ParseWarning } from '../parser/SchemaAwareParser';
import { resolveJunosGroups, type JunosResolution } from './junosInheritance';
import { junosWarnings, inheritedMasks } from './junosRuleView';
import { SecretIndex } from './secrets/secretIndex';
import { selectorText } from './selector';
import { ConfigDocument, defineFact } from './document';

const junosFact = defineFact('juniper-junos/inheritance', resolveJunosGroups);

/** The Cisco IOS symbol table of a configuration (`context.getSymbols()`). */
const symbolsFact = defineFact('cisco-ios/symbols', (doc) => buildCiscoIosSymbolTable(doc.roots));

/**
 * Index structure for fast rule lookup.
 * Reduces selector matching from O(N×R) to O(N×k) where k << R.
 */
interface RuleIndex {
  /** Rules indexed by first keyword of selector (lowercase) */
  byPrefix: Map<string, IRule[]>;
  /** Rules with no selector or selectors and scope 'node' (global rules that run on all nodes) */
  global: IRule[];
  /** Rules with scope 'config': each is called once per run, at its anchor */
  config: IRule[];
  /** Each rule's place in the indexed rules, for the order of a node's calls; filled only when config-scope rules are indexed */
  order: Map<IRule, number>;
  /** Selectors of each indexed rule (`selector` plus `selectors`), in selector form */
  selectors: Map<IRule, string[]>;
}

/**
 * A rule's `selector` and `selectors` in selector form (lower case, each run
 * of whitespace as one space; see {@link selectorText}), without empty ones.
 */
function selectorsOf(rule: IRule): string[] {
  const all = rule.selectors ? [rule.selector, ...rule.selectors] : [rule.selector];
  return all
    .filter((s): s is string => typeof s === 'string' && s.length > 0)
    .map(selectorText);
}

/**
 * Options for RuleEngine.
 */
export interface EngineOptions {
  /** Enable timeout protection for rule execution */
  enableTimeoutProtection?: boolean;
  /** Options for the rule executor (timeout settings) */
  executionOptions?: ExecutionOptions;
}

/**
 * Rule Engine with selector indexing for high-performance rule evaluation.
 *
 * Performance characteristics:
 * - Index build: O(R) where R = number of rules
 * - Per-node lookup: O(1) average case (hash map lookup)
 * - Total scan: O(N×k) where N = nodes, k = average matching rules per node
 *
 * For 500 rules with good selector distribution, k is typically 5-20,
 * giving ~25-100× improvement over naive O(N×R) scanning.
 */
export class RuleEngine {
  private warnings: readonly ParseWarning[] = [];

  /** Parse and inheritance warnings from the latest run, even if no checks ran. */
  public getWarnings(): readonly ParseWarning[] {
    return this.warnings;
  }

  private index: RuleIndex | null = null;
  /**
   * The index of every rule array this engine has indexed, held weakly, so
   * runs that alternate between arrays (one per vendor) do not rebuild. An
   * array changed in place needs buildIndex() again.
   */
  private indexes = new WeakMap<readonly IRule[], RuleIndex>();
  private indexedRules: readonly IRule[] = [];
  private indexVersion = 0;
  private executor: RuleExecutor | null = null;
  private options: EngineOptions;

  constructor(options: EngineOptions = {}) {
    this.options = {
      enableTimeoutProtection: options.enableTimeoutProtection ?? false,
      executionOptions: options.executionOptions,
    };

    if (this.options.enableTimeoutProtection) {
      this.executor = new RuleExecutor(this.options.executionOptions);
    }
  }

  /**
   * Build an index for fast rule lookup.
   * Call this once when rules change, not on every scan.
   *
   * @param rules The rules to index
   */
  public buildIndex(rules: readonly IRule[]): void {
    this.index = {
      byPrefix: new Map(),
      global: [],
      config: [],
      order: new Map(),
      selectors: new Map(),
    };
    this.indexes.set(rules, this.index);
    this.indexedRules = rules;
    this.indexVersion++;

    for (const rule of rules) {
      if (rule.scope === 'config') {
        this.index.config.push(rule);
        continue;
      }
      const selectors = selectorsOf(rule);
      this.index.selectors.set(rule, selectors);
      if (selectors.length === 0) {
        // No selector = global rule, runs on everything
        this.index.global.push(rule);
        continue;
      }

      const prefixes = new Set<string>();
      for (const selector of selectors) {
        prefixes.add(selector.split(/\s+/)[0] ?? selector);
      }

      // Index by first word (prefix) for partial matches, once per prefix so
      // selectors sharing a first word do not run the check twice.
      for (const prefix of prefixes) {
        const prefixBucket = this.index.byPrefix.get(prefix);
        if (prefixBucket) {
          prefixBucket.push(rule);
        } else {
          this.index.byPrefix.set(prefix, [rule]);
        }
      }
    }
    if (this.index.config.length > 0) {
      rules.forEach((rule, i) => this.index?.order.set(rule, i));
    }
  }

  /**
   * Get rules that might match a node.
   * Returns a small subset of total rules based on prefix matching.
   *
   * @param nodeId The node ID in selector form
   * @param anchored The config-scope rules anchored at this node
   * @returns Array of rules that may match the node
   */
  private getCandidateRules(nodeId: string, anchored?: readonly IRule[]): readonly IRule[] {
    if (!this.index) {
      return this.indexedRules; // Fallback to all rules if no index
    }

    const firstSpace = nodeId.indexOf(' ');
    const nodePrefix = firstSpace === -1 ? nodeId : nodeId.slice(0, firstSpace);

    // Start with global rules (always run), with the config-scope rules
    // anchored here among them in rule order
    const { global, order } = this.index;
    const candidates: IRule[] = anchored
      ? [...global, ...anchored].sort((a, b) => (order.get(a) ?? 0) - (order.get(b) ?? 0))
      : [...global];

    // Add rules matching the node's prefix
    const prefixRules = this.index.byPrefix.get(nodePrefix);
    if (prefixRules) {
      candidates.push(...prefixRules);
    }

    return candidates;
  }

  /**
   * Run rules against nodes using the index for fast lookup.
   *
   * Every result leaves the engine with its secrets masked, through the
   * document's secret index (`SecretIndex.of(doc)`): the nodeId as a
   * configuration line (`maskSecretText`), and the nodeId, message and
   * remediation by the secret values of the lines the result reports on (the
   * checked node, the nodes on the result's line, its nodeId); the message
   * and remediation of a result on a section also by those of every line
   * below it. Text about other lines is left as the rule wrote it. Node ids
   * and errors passed to the executor's onTimeout/onError callbacks are
   * masked by the checked node's secrets.
   *
   * Rules see the configuration as `context.doc`; `getAst()` returns its
   * roots, and `getSymbols()` a fact of it, so facts computed in one run are
   * kept for the next run of the same document.
   *
   * @param input The configuration: a document, or the root nodes of a parsed tree (run as `ConfigDocument.of(input)`)
   * @param rules Optional rules array - if provided and different from indexed rules, switches to its index (built on first use)
   * @param context Optional global context to pass to rules
   * @returns Array of RuleResult objects
   */
  public run(
    input: ConfigNode[] | ConfigDocument,
    rules?: readonly IRule[],
    context: Partial<Context> = {}
  ): RuleResult[] {
    // Switch to the rules' index, building it the first time this array is seen
    if (rules && rules !== this.indexedRules) {
      const kept = this.indexes.get(rules);
      if (kept) {
        this.index = kept;
        this.indexedRules = rules;
      } else {
        this.buildIndex(rules);
      }
    }

    const doc = input instanceof ConfigDocument ? input : ConfigDocument.of(input);
    const resolved = doc.vendor?.id === 'juniper-junos' ? doc.memo(junosFact) : undefined;
    this.warnings = resolved?.unresolved.length ? [...doc.warnings, ...junosWarnings(resolved)] : doc.warnings;
    if (this.indexedRules.length === 0) return [];
    if (!resolved || resolved.effective === doc) return this.evaluate(doc, context);

    // Retain one index and one executor. Each rule runs on exactly one view.
    const physical = this.evaluate(doc, context, 'physical');
    const effective = this.evaluate(resolved.effective, context, 'effective', doc, resolved);
    return physical.concat(effective);
  }

  private evaluate(
    doc: ConfigDocument, context: Partial<Context>, view?: 'physical' | 'effective',
    physical = doc, resolved?: JunosResolution
  ): RuleResult[] {
    const applies = (rule: IRule) => !view || (rule.junosView ?? 'effective') === view;
    const nodes = doc.roots;
    const results: RuleResult[] = [];
    /** The node each result was produced for (same index as `results`). */
    const checked: ConfigNode[] = [];
    const secrets = SecretIndex.of(physical);
    const inherited = resolved && inheritedMasks(resolved, secrets);
    const mask = (node: ConfigNode, text: string): string =>
      inherited ? inherited.text(node, text) : secrets.maskForNode(node, text);

    // One context for the run. The symbol table is a fact of the document:
    // built on the first getSymbols() call and kept with the document.
    const ruleContext: Context = {
      ...context,
      doc,
      getAst: () => nodes,
      getSymbols: () => doc.memo(symbolsFact),
    };

    const failed = (rule: IRule, node: ConfigNode, error: unknown): RuleResult => ({
      passed: false,
      message: `Rule execution error: ${error instanceof Error ? error.message : String(error)}`,
      ruleId: rule.id,
      nodeId: node.id,
      level: 'error',
      loc: node.loc,
    });

    // Config-scope rules, resolved to their anchors once per run. A rule is
    // called only if the walk reaches its anchor, so an anchor that is not a
    // node of this document gives no call. An anchor runs like a check (through
    // the executor when timeout protection is on), and one that throws fails
    // at the first statement.
    const first = doc.firstStatement();
    const anchored = new Map<ConfigNode, IRule[]>();
    const anchorErrors = new Map<IRule, RuleResult[]>();
    for (const rule of this.index?.config ?? []) {
      if (!applies(rule)) continue;
      const { anchor } = rule;
      let at = anchor ? undefined : first;
      if (anchor && first) {
        const find = (): RuleResult[] => {
          at = anchor(doc);
          return [];
        };
        let failure: RuleResult[] = [];
        if (this.executor) {
          const maskLine = (text: string): string => mask(first, text);
          failure = this.executor.execute({ ...rule, check: find }, first, ruleContext, maskLine);
        } else {
          try {
            find();
          } catch (error) {
            failure = [failed(rule, first, error)];
          }
        }
        if (failure.length > 0) {
          at = first;
          anchorErrors.set(rule, failure);
        }
      }
      if (at) anchored.set(at, [...(anchored.get(at) ?? []), rule]);
    }

    const visit = (node: ConfigNode): void => {
      // Only check candidate rules, not all rules
      // Compared in selector form; the node's own id keeps the text as written.
      const nodeId = selectorText(node.id);
      const candidates = this.getCandidateRules(nodeId, anchored.get(node));
      const maskLine = (text: string): string => mask(node, text);
      for (const rule of candidates) {
        if (!applies(rule)) continue;
        if (rule.scope === 'config') {
          const failure = anchorErrors.get(rule);
          if (failure) {
            for (const result of failure) {
              results.push(result);
              checked.push(node);
            }
            continue;
          }
        } else if (!this.matchesSelector(nodeId, rule) || (rule.at === 'top' && !doc.isTopLevel(node))) {
          continue;
        }
        // Use executor if timeout protection is enabled
        if (this.executor) {
          for (const result of this.executor.execute(rule, node, ruleContext, maskLine)) {
            results.push(result);
            checked.push(node);
          }
        } else {
          // Direct execution without timeout protection. A check may
          // return one result or one per finding.
          try {
            for (const result of toRuleResults(rule.check(node, ruleContext))) {
              results.push(result);
              checked.push(node);
            }
          } catch (error) {
            results.push(failed(rule, node, error));
            checked.push(node);
          }
        }
      }

      // Recurse into children
      for (const child of node.children) {
        visit(child);
      }
    };

    for (const node of nodes) {
      visit(node);
    }

    return results.map((result, i) => {
      const node = checked[i];
      if (!node) return result;
      return inherited ? inherited.result(node, result) : secrets.maskResult(result, node);
    });
  }

  /**
   * Checks if a node matches one of a rule's selectors (`selector` plus
   * `selectors`). Uses case-insensitive prefix matching in which a run of
   * whitespace counts as one space; a rule without selectors matches every
   * node.
   *
   * @param nodeId The node's id in selector form ({@link selectorText})
   * @param rule The rule
   * @returns True if the node matches the rule's selectors
   */
  private matchesSelector(nodeId: string, rule: IRule): boolean {
    const selectors = this.index?.selectors.get(rule) ?? selectorsOf(rule);
    return selectors.length === 0 || selectors.some((s) => nodeId.startsWith(s));
  }

  /**
   * Check if the index needs rebuilding.
   * Useful for determining when to call buildIndex().
   *
   * @param rules The rules to check against
   * @returns True if the rules differ from the rules of the current index (a run without rules would not use them)
   */
  public needsReindex(rules: readonly IRule[]): boolean {
    return rules !== this.indexedRules;
  }

  /**
   * Get the current index version.
   * Increments each time buildIndex() is called.
   */
  public getIndexVersion(): number {
    return this.indexVersion;
  }

  /**
   * Get statistics about the current index.
   * Useful for debugging and performance monitoring.
   */
  public getIndexStats(): {
    totalRules: number;
    globalRules: number;
    prefixBuckets: number;
    avgRulesPerPrefix: number;
  } {
    if (!this.index) {
      return {
        totalRules: 0,
        globalRules: 0,
        prefixBuckets: 0,
        avgRulesPerPrefix: 0,
      };
    }

    const prefixBuckets = this.index.byPrefix.size;
    let totalPrefixRules = 0;
    for (const bucket of this.index.byPrefix.values()) {
      totalPrefixRules += bucket.length;
    }

    return {
      totalRules: this.indexedRules.length,
      globalRules: this.index.global.length,
      prefixBuckets,
      avgRulesPerPrefix: prefixBuckets > 0 ? totalPrefixRules / prefixBuckets : 0,
    };
  }

  /**
   * Clear the index, and every index kept for other rule arrays, and release memory.
   */
  public clearIndex(): void {
    this.index = null;
    this.indexes = new WeakMap();
    this.indexedRules = [];
  }

  /**
   * Get the rule executor (if timeout protection is enabled).
   */
  public getExecutor(): RuleExecutor | null {
    return this.executor;
  }

  /**
   * Get list of auto-disabled rules (if timeout protection is enabled).
   */
  public getDisabledRules(): string[] {
    return this.executor?.getDisabledRules() ?? [];
  }

  /**
   * Re-enable a previously disabled rule.
   */
  public enableRule(ruleId: string): void {
    this.executor?.enableRule(ruleId);
  }

  /**
   * Reset executor state (timeout counts, disabled rules).
   */
  public resetExecutor(): void {
    this.executor?.resetAll();
  }
}
