// packages/cli/src/sarif.ts

declare const __VERSION__: string;

import type { ScanProvenance } from './provenance';
import type {
  ConfigDocument,
  ConsistencyProfile,
  ConfigNode,
  ParseWarning,
  RuleResult,
  IRule,
  IPSummary,
  Tag,
  SuppressedResult,
  SuppressionInfo,
} from '@sentriflow/core';
import { SECRET_MASK, SecretIndex, maskSecretWords, sanitizeText } from '@sentriflow/core';
import { builtInRuleDocsUrl } from '@sentriflow/rules-default';
import { relative } from 'path';
import { createHash } from 'crypto';
import { resolveVersion } from './cliOptions';

/** Tool version; falls back when the build-time define is absent (running from source). */
const TOOL_VERSION = resolveVersion(
  typeof __VERSION__ !== 'undefined' ? __VERSION__ : undefined
);

/**
 * SARIF rule definition with SEC-007 security metadata support.
 */
interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: string };
  helpUri?: string;
  help?: { text: string; markdown: string };
  /** SEC-007: CWE taxonomy relationships */
  relationships?: Array<{
    target: { id: string; toolComponent: { name: string } };
    kinds: string[];
  }>;
  /** SEC-007: Additional properties for security metadata */
  properties?: {
    'security-severity'?: string;
    'cvss-vector'?: string;
    tags?: string[];
    /** Rule category for grouping (e.g., 'authentication', 'routing') */
    category?: string | string[];
  };
}

/**
 * Options for SARIF generation.
 */
export interface SarifOptions {
  provenance?: ScanProvenance | undefined;
  /** Use relative paths instead of absolute paths (L-3 fix) */
  relativePaths?: boolean;
  /** Base directory for relative path calculation */
  baseDir?: string;
  /**
   * Include passed results (emitted with kind "pass"). Default false: SARIF
   * consumers such as GitHub Code Scanning only want findings.
   */
  includePassed?: boolean;
  /**
   * The reported lines of the scanned file (single-file generation), each
   * masked by the scan in its section's context ({@link maskedLinesOf}), by
   * 0-based line number. A result's partial fingerprint is built from its
   * line here; a reported line missing here is fingerprinted fully masked.
   */
  maskedLines?: Readonly<Record<number, string>>;
  /**
   * Suppressed findings of the scanned file (single-file generation). Emitted
   * as results carrying a SARIF `suppressions` array, which GitHub Code
   * Scanning shows as dismissed instead of open alerts.
   */
  suppressed?: SuppressedResult[];
  /** Why a single-file scan yielded no results. */
  skipped?: FileResults['skipped'];
  /** Diagnostics that prevented a complete scan. */
  warnings?: readonly ParseWarning[];
}

/**
 * Results for a single file in multi-file scanning.
 */
export interface FileResults {
  /** Internal evidence transferred from the directory scanner only on explicit opt-in. */
  consistencyProfile?: ConsistencyProfile;
  consistencyExclusion?: string;
  partial?: true;
  filePath: string;
  results: RuleResult[];
  /** Assessment validation performed before any results were filtered. */
  invalidPassedValue?: boolean;
  vendor?: { id: string; name: string };
  /** IP/subnet summary extracted from the file */
  ipSummary?: IPSummary;
  /** Set when the file was not scanned (e.g. vendor could not be auto-detected) */
  skipped?: { reason: string; code?: 'INPUT_UNAVAILABLE' | 'SCAN_FAILED' | 'NO_STATEMENTS' };
  /** The file's reported lines, masked by the scan (see {@link SarifOptions.maskedLines}) */
  maskedLines?: Readonly<Record<number, string>>;
  /** Findings suppressed by inline directives or the suppression file */
  suppressed?: SuppressedResult[];
  /** Diagnostics that prevented a complete scan. */
  warnings?: readonly ParseWarning[];
}

const CWE_GUID = '1A0F2A4E-3B93-4C4E-8CC7-9A4E3A5B9A3A';

/** Strips a leading "CWE-" (case-insensitive) so "CWE-798" becomes "798". */
function cweNumber(cweId: string): string {
  return cweId.replace(/^cwe-/i, '').trim();
}

/**
 * Decision 0003: `security-severity` for security rules (rules with a CWE) that
 * carry no CVSS score. GitHub Code Scanning ranks by this value; a fixed table
 * by level avoids inventing CVSS vectors.
 */
const LEVEL_SECURITY_SEVERITY: Record<IRule['metadata']['level'], string> = {
  error: '8.0',
  warning: '5.0',
  info: '2.0',
};

/** CVSS score when the rule has one, else the level table for CWE-tagged rules. */
function securitySeverity(rule: IRule): string | undefined {
  const sec = rule.metadata.security;
  if (sec?.cvssScore !== undefined) return String(sec.cvssScore);
  if (sec?.cwe && sec.cwe.length > 0) return LEVEL_SECURITY_SEVERITY[rule.metadata.level];
  return undefined;
}

/** Display path used in artifactLocation.uri. */
function toUri(filePath: string, options: SarifOptions): string {
  return options.relativePaths
    ? relative(options.baseDir ?? process.cwd(), filePath)
    : filePath;
}

/**
 * Path used for fingerprinting. Always relative to the base directory (never
 * absolute) so the same repository yields the same fingerprints on any machine.
 */
function fingerprintPath(filePath: string, options: SarifOptions): string {
  if (filePath.startsWith('<')) return filePath; // e.g. <stdin>
  return relative(options.baseDir ?? process.cwd(), filePath).replace(
    /\\/g,
    '/'
  );
}

function normaliseText(text: string): string {
  return text.trim().replace(/\s+/g, ' ');
}

/**
 * Message as fingerprinted: whitespace collapsed and digit runs ignored, so a
 * count or other number in the message does not open a new alert when it
 * changes.
 */
function normaliseMessage(message: string): string {
  return normaliseText(message).replace(/\d+/g, '#');
}

/** Whether `text` still holds one of a statement's secret words (`SecretIndex.pieces`, lower case). */
function holdsPiece(text: string, pieces: ReadonlySet<string>): boolean {
  if (pieces.size === 0) return false;
  const lower = text.toLowerCase();
  for (const piece of pieces) if (piece !== '' && lower.includes(piece)) return true;
  return false;
}

/**
 * The lines that the SARIF results of a scan report, each masked by the
 * scan's secret index, by 0-based line number: the lines of the failed
 * results (and of the passed ones with `includePassed`) and of the
 * suppressed findings. An `absent` finding's line is only an anchor and is
 * left out. Without a document there are none, and every reported line is
 * fingerprinted fully masked.
 *
 * A line is first masked in its context (`SecretIndex.maskedLine`). A line
 * can hold several statements, and one of them can hold a value that is a
 * secret only in its own context (a value below a bare `secret {` followed
 * by `} port 1812;`). So each statement that starts on the line is checked:
 * if the line still holds one of its secret words, the index masks the line
 * again for that statement (`SecretIndex.maskForNode`). A line whose words
 * hold no value is then cut after its first value ({@link cutAfterValue}).
 */
export function maskedLinesOf(
  document: ConfigDocument | null,
  results: readonly RuleResult[],
  suppressed: readonly SuppressedResult[] = [],
  includePassed = false
): Record<number, string> {
  const lines: Record<number, string> = {};
  if (!document) return lines;
  /** The node ids of the results reported on each line. */
  const wanted = new Map<number, string[]>();
  const add = (result: RuleResult): void => {
    const line = result.loc?.startLine;
    if (line === undefined || result.absent) return;
    const ids = wanted.get(line);
    if (ids) ids.push(result.nodeId);
    else wanted.set(line, [result.nodeId]);
  };
  for (const result of results) if (includePassed || !result.passed) add(result);
  for (const { result } of suppressed) add(result);
  if (wanted.size === 0) return lines;
  // the statements that start on each reported line
  const nodesOn = new Map<number, ConfigNode[]>();
  const walk = (nodes: readonly ConfigNode[]): void => {
    for (const node of nodes) {
      const line = node.loc?.startLine;
      if (node.type !== 'virtual_root' && line !== undefined && wanted.has(line)) {
        const at = nodesOn.get(line);
        if (at) at.push(node);
        else nodesOn.set(line, [node]);
      }
      walk(node.children);
    }
  };
  walk(document.roots);
  const index = SecretIndex.of(document);
  const source = document.lines();
  for (const [line, ids] of wanted) {
    let text = index.maskedLine(line);
    for (const node of nodesOn.get(line) ?? []) {
      if (holdsPiece(text, index.pieces(node))) text = index.maskForNode(node, text);
    }
    lines[line] = cutAfterValue(text, source[line - document.startLine], ids);
  }
  return lines;
}

/**
 * A reported line whose words hold no value, read alone or in an SNMP
 * section (`maskSecretWords`), but which the scan masked: the mask stands for
 * a value too short to be a word's secret (`password 0 my dog barks`, where
 * the value is the rest of the line) or one only a statement's own context
 * finds. Such a line is cut at its first mask, or where a reported node id's
 * first mask stands when the line starts with the words before it, whichever
 * comes first, and the rest is masked: no word after the value is hashed. A
 * line whose words hold a value is kept as masked, except for ISAKMP keys.
 * A key can mask the command word itself. Always cut these lines so stronger
 * masking cannot restore the peer suffix. Otherwise identical findings for
 * different peers are distinguished by their SARIF occurrence suffixes.
 */
function cutAfterValue(masked: string, source: string | undefined, nodeIds: readonly string[]): string {
  if (source === undefined || !masked.includes(SECRET_MASK)) return masked;
  if (!/^crypto\s+isakmp\s+key\s/i.test(sanitizeText(source)) &&
      (maskSecretWords(source).includes(SECRET_MASK) || maskSecretWords(source, { snmp: true }).includes(SECRET_MASK))) return masked;
  const line = normaliseText(masked);
  let end = line.indexOf(SECRET_MASK);
  let cut = `${line.slice(0, end)}${SECRET_MASK}`;
  for (const id of nodeIds) {
    const at = id.indexOf(SECRET_MASK);
    const shown = at < 0 ? '' : normaliseText(id.slice(0, at));
    if (shown !== '' && shown.length < end && line.startsWith(shown)) {
      end = shown.length;
      cut = `${shown} ${SECRET_MASK}`;
    }
  }
  return cut;
}

/** A quote, backtick or backslash: a line holding one may pair its quotes in more than one way. */
const QUOTING = /["'`\\]/;

/**
 * The reported line as fingerprinted: the line as the scan masked it
 * (`maskedLinesOf`), with whitespace collapsed. SARIF masks no line itself.
 * Two lines that differ only outside their secret
 * (`snmp-server community **** RO` and `... **** RW`) stay apart, and
 * rotating a secret keeps the alert.
 *
 * - An `absent` finding gives undefined: its line is only an anchor.
 * - A result without a line, or on a blank one, gives its node id (masked by
 *   the engine).
 * - A reported line with no masked line gives the mask alone: it fails
 *   closed and is never hashed as written.
 *
 * The cut: the engine masks a node id from a secret value to its end. Let
 * `shown` be the node id up to its first mask. The line is cut after `shown`,
 * and the rest masked, when all of these hold:
 * - the node id holds a mask, and `shown` is not empty;
 * - the masked line starts with `shown`;
 * - the masked line masks nothing (`ntp server 192.0.2.1 key 1`, where the
 *   id masks the value), holds a quote, backtick or backslash (a reading
 *   of the quotes may take a later word for a value), or holds a word
 *   between `shown` and its own first mask (a value the node id reads and
 *   the line's words do not).
 * A line whose node id is rebuilt (the last words of a `set` line) does not
 * start with `shown` and is not cut.
 * @internal
 */
export function fingerprintInput(maskedLine: string | undefined, result: RuleResult): string | undefined {
  if (result.absent) return undefined;
  if (!result.loc) return normaliseText(result.nodeId);
  if (maskedLine === undefined) return SECRET_MASK;
  const line = normaliseText(maskedLine);
  if (line === '') return normaliseText(result.nodeId);
  const at = result.nodeId.indexOf(SECRET_MASK);
  if (at < 0) return line;
  const shown = normaliseText(result.nodeId.slice(0, at));
  if (shown === '' || !line.startsWith(shown)) return line;
  const first = line.indexOf(SECRET_MASK);
  return first < 0 || first > shown.length + 1 || QUOTING.test(line) ? `${shown} ${SECRET_MASK}` : line;
}

/**
 * The text whose sha256 is a result's `primaryLocationLineHash` (before the
 * occurrence suffix): the rule id, the normalised message, the reported line
 * as fingerprinted ({@link fingerprintInput}; empty for an `absent` finding)
 * and the fingerprint path. The SARIF builder hashes exactly this; it is
 * exported so masking checks read what is hashed.
 * @internal
 */
export function sarifHashInput(
  result: RuleResult,
  maskedLines: Readonly<Record<number, string>> | undefined,
  fpPath: string
): string {
  const line = result.loc ? maskedLines?.[result.loc.startLine] : undefined;
  return `${result.ruleId}\n${normaliseMessage(result.message)}\n${fingerprintInput(line, result) ?? ''}\n${fpPath}`;
}

/**
 * Builds SARIF results for one file. Each result carries a
 * `primaryLocationLineHash` partial fingerprint derived from the rule id, the
 * normalised message, the normalised text of the reported line as the scan
 * masked it (so the hash neither depends on nor confirms a secret) and the
 * relative file path, so alerts survive line shifts and absolute-path
 * differences, and several results of one rule on one line (one per service,
 * say) are told apart by their messages. A finding about absent configuration
 * (`absent`) leaves out the line text: its line is only an anchor. Only
 * identical hashes within a file get an ":N" occurrence suffix, so a result
 * disappearing does not renumber its siblings. Suppressed findings are appended
 * with a SARIF `suppressions` entry (kind inSource/external, status
 * accepted, justification).
 */
function buildSarifResults(
  results: RuleResult[],
  filePath: string,
  maskedLines: Readonly<Record<number, string>> | undefined,
  ruleIndexById: Map<string, number>,
  options: SarifOptions,
  suppressed: SuppressedResult[] = []
) {
  const uri = toUri(filePath, options);
  const fpPath = fingerprintPath(filePath, options);
  const occurrences = new Map<string, number>();

  const items: Array<{ result: RuleResult; suppression?: SuppressionInfo }> = [
    ...results
      .filter((result) => options.includePassed || !result.passed)
      .map((result) => ({ result })),
    ...suppressed,
  ];

  const hashes = items.map(({ result }) =>
    createHash('sha256').update(sarifHashInput(result, maskedLines, fpPath)).digest('hex').slice(0, 32)
  );

  // Occurrence suffixes are numbered in line order (not output order), so
  // suppressing one of several identical findings does not renumber the rest.
  const occurrenceOf = new Array<number>(items.length).fill(1);
  const byLine = items
    .map((item, i) => ({ i, line: item.result.loc?.startLine ?? Number.POSITIVE_INFINITY }))
    .sort((a, b) => a.line - b.line || a.i - b.i);
  for (const { i } of byLine) {
    const hash = hashes[i] ?? '';
    const occurrence = (occurrences.get(hash) ?? 0) + 1;
    occurrences.set(hash, occurrence);
    occurrenceOf[i] = occurrence;
  }

  return items.map(({ result, suppression }, i) => {
    const hash = hashes[i] ?? '';
    const occurrence = occurrenceOf[i] ?? 1;

    const ruleIndex = ruleIndexById.get(result.ruleId);
    return {
      ruleId: result.ruleId,
      ...(ruleIndex !== undefined && { ruleIndex }),
      ...(result.passed && { kind: 'pass' }),
      level: result.level === 'info' ? 'note' : result.level,
      message: {
        text: result.message,
      },
      locations: result.loc
        ? [
            {
              physicalLocation: {
                artifactLocation: { uri },
                region: {
                  startLine: result.loc.startLine + 1, // SARIF is 1-based
                  endLine: result.loc.endLine + 1,
                },
              },
            },
          ]
        : [],
      partialFingerprints: {
        primaryLocationLineHash: `${hash}:${occurrence}`,
      },
      ...(suppression && {
        suppressions: [
          {
            kind: suppression.kind,
            status: 'accepted',
            justification: suppression.justification,
          },
        ],
      }),
    };
  });
}

/**
 * Builds rule definitions plus the CWE taxonomy component (if referenced).
 * SEC-007: includes security metadata (CWE, CVSS) when available.
 */
function buildRulesAndTaxonomy(rules: IRule[] | undefined) {
  const cweIds = new Set<string>();

  const sarifRules: SarifRule[] =
    rules?.map((rule) => {
      const base: SarifRule = {
        id: rule.id,
        name: rule.id,
        shortDescription: { text: rule.metadata.remediation ?? rule.id },
        defaultConfiguration: {
          level: rule.metadata.level === 'info' ? 'note' : rule.metadata.level,
        },
      };

      // Built-in rules only: a custom rule id gets no link.
      const docsUrl = builtInRuleDocsUrl(rule.id);
      if (docsUrl !== undefined) {
        const remediation = rule.metadata.remediation;
        const link = `[Rule documentation](${docsUrl})`;
        base.helpUri = docsUrl;
        base.help = {
          text: remediation ? `${remediation}\n\nSee ${docsUrl}` : `See ${docsUrl}`,
          markdown: remediation ? `${remediation}\n\n${link}` : link,
        };
      }

      const secMeta = rule.metadata.security;

      if (secMeta?.cwe && secMeta.cwe.length > 0) {
        base.relationships = secMeta.cwe.map((cweId) => {
          const id = cweNumber(cweId);
          cweIds.add(id);
          return {
            target: { id, toolComponent: { name: 'CWE' } },
            kinds: ['relevant'],
          };
        });
      }

      const severity = securitySeverity(rule);
      const hasTags = rule.metadata.tags && rule.metadata.tags.length > 0;
      const hasCategory = rule.category !== undefined;

      if (severity !== undefined || secMeta?.cvssVector || hasTags || hasCategory) {
        base.properties = {};
        if (hasCategory) {
          base.properties.category = rule.category;
        }
        if (severity !== undefined) {
          base.properties['security-severity'] = severity;
        }
        if (secMeta?.cvssVector) {
          base.properties['cvss-vector'] = secMeta.cvssVector;
        }
        if (hasTags) {
          base.properties.tags = rule.metadata.tags!.map((t) => t.label);
        }
      }

      return base;
    }) ?? [];

  const ruleIndexById = new Map<string, number>();
  sarifRules.forEach((r, i) => {
    if (!ruleIndexById.has(r.id)) ruleIndexById.set(r.id, i);
  });

  const hasCwe = cweIds.size > 0;
  const cweTaxonomy = hasCwe
    ? {
        name: 'CWE',
        version: '4.13',
        guid: CWE_GUID,
        informationUri: 'https://cwe.mitre.org/',
        organization: 'MITRE',
        shortDescription: { text: 'Common Weakness Enumeration' },
        taxa: [...cweIds]
          .sort((a, b) => Number(a) - Number(b) || a.localeCompare(b))
          .map((id) => ({ id, name: `CWE-${id}` })),
      }
    : undefined;

  const supportedTaxonomies = hasCwe
    ? [{ name: 'CWE', index: 0, guid: CWE_GUID }]
    : undefined;

  return { sarifRules, ruleIndexById, cweTaxonomy, supportedTaxonomies };
}

/**
 * Skipped and partial files stay visible even when no rule returned a finding.
 * SARIF represents them as tool notifications on one unsuccessful invocation.
 */
function incompleteInvocations(
  files: readonly Pick<FileResults, 'filePath' | 'skipped' | 'warnings'>[],
  options: SarifOptions,
) {
  const notifications = [];
  for (const file of files) {
    if (!file.skipped && !file.warnings?.length) continue;
    const uri = toUri(file.filePath, options);
    if (file.skipped && !file.warnings?.length) {
      const code = file.skipped.code;
      const hint = code ? '' : '. Re-run with --vendor <vendor>.';
      notifications.push({
        level: 'error',
        ...(code && { descriptor: { id: code } }),
        message: { text: `Skipped ${uri}: ${file.skipped.reason}${hint}` },
      });
    }
    for (const warning of file.warnings ?? []) {
      notifications.push({
        level: 'warning',
        descriptor: { id: warning.code },
        message: { text: warning.message },
        locations: warning.lines.map((line) => ({
          physicalLocation: { artifactLocation: { uri }, region: { startLine: line + 1 } },
        })),
      });
    }
  }
  return notifications.length
    ? { invocations: [{ executionSuccessful: false, toolExecutionNotifications: notifications }] }
    : {};
}

/**
 * Generates a SARIF report from the given rule results.
 *
 * Passed results are omitted unless `options.includePassed` is set.
 *
 * @param results The array of RuleResult objects.
 * @param filePath The path to the scanned file.
 * @param rules Optional array of rules to include metadata in report.
 * @param options Optional SARIF generation options.
 * @param ipSummary Optional IP/subnet summary to include in properties.
 * @returns A string containing the JSON-formatted SARIF report.
 */
export function generateSarif(
  results: RuleResult[],
  filePath: string,
  rules?: IRule[],
  options: SarifOptions = {},
  ipSummary?: IPSummary
): string {
  return JSON.stringify(buildSarif(results, filePath, rules, options, ipSummary), null, 2);
}

/**
 * Builds the SARIF report object that {@link generateSarif} serialises
 * (the CLI writes it in pieces, so a large report is never one string).
 */
export function buildSarif(
  results: RuleResult[],
  filePath: string,
  rules?: IRule[],
  options: SarifOptions = {},
  ipSummary?: IPSummary
) {
  const { sarifRules, ruleIndexById, cweTaxonomy, supportedTaxonomies } =
    buildRulesAndTaxonomy(rules);
  const sarifResults = buildSarifResults(
    results,
    filePath,
    options.maskedLines,
    ruleIndexById,
    options,
    options.suppressed
  );

  const report = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sentriflow',
            version: TOOL_VERSION,
            informationUri: 'https://github.com/sentriflow/sentriflow',
            rules: sarifRules,
            ...(supportedTaxonomies && { supportedTaxonomies }),
          },
        },
        ...(cweTaxonomy && { taxonomies: [cweTaxonomy] }),
        results: sarifResults,
        ...incompleteInvocations([{ filePath, skipped: options.skipped, warnings: options.warnings }], options),
        // Include IP summary in properties if available
        ...((ipSummary || options.provenance) && {
          properties: {
            ...(ipSummary && { ipSummary }),
            ...(options.provenance && { provenance: options.provenance }),
          },
        }),
      },
    ],
  };

  return report;
}

/**
 * Aggregates multiple IPSummary objects into a single deduplicated summary.
 */
function aggregateIPSummaries(summaries: IPSummary[]): IPSummary | undefined {
  if (summaries.length === 0) return undefined;

  // Use Sets for deduplication
  const ipv4Set = new Set<string>();
  const ipv6Set = new Set<string>();
  const ipv4SubnetSet = new Set<string>();
  const ipv6SubnetSet = new Set<string>();

  for (const summary of summaries) {
    for (const ip of summary.ipv4Addresses) ipv4Set.add(ip);
    for (const ip of summary.ipv6Addresses) ipv6Set.add(ip);
    for (const subnet of summary.ipv4Subnets) ipv4SubnetSet.add(subnet);
    for (const subnet of summary.ipv6Subnets) ipv6SubnetSet.add(subnet);
  }

  const ipv4Addresses = [...ipv4Set].sort((a, b) => {
    const aParts = a.split('.').map(Number);
    const bParts = b.split('.').map(Number);
    for (let i = 0; i < 4; i++) {
      if ((aParts[i] ?? 0) !== (bParts[i] ?? 0)) {
        return (aParts[i] ?? 0) - (bParts[i] ?? 0);
      }
    }
    return 0;
  });

  const ipv6Addresses = [...ipv6Set].sort();
  const ipv4Subnets = [...ipv4SubnetSet].sort();
  const ipv6Subnets = [...ipv6SubnetSet].sort();

  return {
    ipv4Addresses,
    ipv6Addresses,
    ipv4Subnets,
    ipv6Subnets,
    counts: {
      ipv4: ipv4Addresses.length,
      ipv6: ipv6Addresses.length,
      ipv4Subnets: ipv4Subnets.length,
      ipv6Subnets: ipv6Subnets.length,
      total:
        ipv4Addresses.length +
        ipv6Addresses.length +
        ipv4Subnets.length +
        ipv6Subnets.length,
    },
  };
}

/**
 * Generates a combined SARIF report from multiple file results.
 *
 * @param fileResults Array of file results to include in the report.
 * @param rules Optional array of rules to include metadata in report.
 * @param options Optional SARIF generation options.
 * @returns A string containing the JSON-formatted SARIF report.
 */
export function generateMultiFileSarif(
  fileResults: FileResults[],
  rules?: IRule[],
  options: SarifOptions = {}
): string {
  return JSON.stringify(buildMultiFileSarif(fileResults, rules, options), null, 2);
}

/**
 * Builds the SARIF report object that {@link generateMultiFileSarif} serialises.
 */
export function buildMultiFileSarif(
  fileResults: FileResults[],
  rules?: IRule[],
  options: SarifOptions = {}
) {
  // Aggregate IP summaries from all files
  const aggregatedIpSummary = aggregateIPSummaries(
    fileResults.map((fr) => fr.ipSummary).filter((s): s is IPSummary => !!s)
  );

  const { sarifRules, ruleIndexById, cweTaxonomy, supportedTaxonomies } =
    buildRulesAndTaxonomy(rules);

  // Aggregate all results from all files
  const allSarifResults = fileResults.flatMap(({ filePath, results, maskedLines, suppressed }) =>
    buildSarifResults(results, filePath, maskedLines, ruleIndexById, options, suppressed)
  );

  // Collect all unique artifact URIs for the artifacts array
  const artifactUris = [
    ...new Set(
      fileResults.map(({ filePath }) =>
        options.relativePaths
          ? relative(options.baseDir ?? process.cwd(), filePath)
          : filePath
      )
    ),
  ];

  const report = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sentriflow',
            version: TOOL_VERSION,
            informationUri: 'https://github.com/sentriflow/sentriflow',
            rules: sarifRules,
            ...(supportedTaxonomies && { supportedTaxonomies }),
          },
        },
        // Include artifacts array for multi-file reports
        artifacts: artifactUris.map((uri) => ({
          location: { uri },
        })),
        ...(cweTaxonomy && { taxonomies: [cweTaxonomy] }),
        results: allSarifResults,
        ...incompleteInvocations(fileResults, options),
        // Include aggregated IP summary in properties if available
        ...((aggregatedIpSummary || options.provenance) && {
          properties: {
            ...(aggregatedIpSummary && { ipSummary: aggregatedIpSummary }),
            ...(options.provenance && { provenance: options.provenance }),
          },
        }),
      },
    ],
  };

  return report;
}
