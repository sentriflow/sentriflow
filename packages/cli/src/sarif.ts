// packages/cli/src/sarif.ts

declare const __VERSION__: string;

import type {
  RuleResult,
  IRule,
  IPSummary,
  Tag,
  SuppressedResult,
  SuppressionInfo,
} from '@sentriflow/core';
import { SECRET_MASK, maskSecretWords } from '@sentriflow/core';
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
   * Source text of the scanned file (single-file generation). Used to derive
   * stable partial fingerprints from the reported line.
   */
  sourceText?: string;
  /**
   * Suppressed findings of the scanned file (single-file generation). Emitted
   * as results carrying a SARIF `suppressions` array, which GitHub Code
   * Scanning shows as dismissed instead of open alerts.
   */
  suppressed?: SuppressedResult[];
}

/**
 * Results for a single file in multi-file scanning.
 */
export interface FileResults {
  filePath: string;
  results: RuleResult[];
  vendor?: { id: string; name: string };
  /** IP/subnet summary extracted from the file */
  ipSummary?: IPSummary;
  /** Set when the file was not scanned (e.g. vendor could not be auto-detected) */
  skipped?: { reason: string };
  /** Source text of the file, used for stable partial fingerprints */
  content?: string;
  /** Findings suppressed by inline directives or the suppression file */
  suppressed?: SuppressedResult[];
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
 * The positions of `raw` that `masked` (`raw` with runs of it replaced by the mask) shows; none when the
 * two do not line up.
 */
function shownIn(raw: string, masked: string): Uint8Array {
  const shown = new Uint8Array(raw.length);
  const parts = masked.split(SECRET_MASK);
  let at = 0;
  for (const [i, part] of parts.entries()) {
    const pos = i === 0 ? (raw.startsWith(part) ? 0 : -1) : i < parts.length - 1 ? raw.indexOf(part, at) : raw.endsWith(part) ? raw.length - part.length : -1;
    if (pos < at) return new Uint8Array(raw.length);
    shown.fill(1, pos, pos + part.length);
    at = pos + part.length;
  }
  return shown;
}

/**
 * `raw` showing only what it shows up to `end` in every one of its `forms` (each `raw` with some of
 * it masked); the rest is masked.
 */
function maskedByAll(raw: string, forms: readonly string[], end: number): string {
  const shown = forms.map((form) => shownIn(raw, form));
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    if (i < end && shown.every((s) => s[i] === 1)) out += raw[i];
    else if (!out.endsWith(SECRET_MASK)) out += SECRET_MASK;
  }
  return out;
}

/**
 * A quoted string that stands as a word of its own: white space or the line's start before it, and after
 * it white space, the line's end, or a `;` that one of those follows. White space is what separates the
 * words the masking reads (space, tab, line feed, vertical tab, form feed, carriage return); a Unicode
 * space does not, so a string next to one is glued. It holds no quote, backtick or backslash. Every
 * reading pairs its quotes alike; a string glued to other text (`name="x"`, `"x";<b>`) may be read
 * another way.
 */
const WORD_STRING = /(^|[ \t\n\v\f\r])(?:"[^"'`\\]*"|'[^"'`\\]*')(?=[ \t\n\v\f\r]|$|;(?:[ \t\n\v\f\r]|$))/g;

/**
 * The reported line as fingerprinted: its secret words masked and the rest
 * kept, so two lines that differ only outside their secret
 * (`snmp-server community **** RO` and `... **** RW`) stay apart. A line
 * whose secret only its section shows (Junos `community X {` under `snmp`)
 * is masked as the engine masked the result's node id: as its words read
 * below `snmp` when that masks any, else up to the node id's first mask.
 * A quote can pair up in more than one way, and these forms may read it
 * differently, so on a line with a quote, backtick or backslash outside
 * a string standing as a word of its own (`secret "x y";`), whatever any
 * of them masks is masked.
 */
function fingerprintLine(lineText: string, nodeId: string): string {
  const line = normaliseText(maskSecretWords(lineText));
  const at = nodeId.indexOf(SECRET_MASK);
  if (at < 0) return line;
  const quoted = /["'`\\]/.test(lineText.replace(WORD_STRING, '$1'));
  if (!quoted && line.includes(SECRET_MASK)) return line;
  const raw = normaliseText(lineText);
  const shown = normaliseText(nodeId.slice(0, at));
  if (!raw.startsWith(shown)) return line;
  // a node id masked from its start is the line, all of it a secret, when it has as many words; any other
  // (the last words of a `set` line, a name a rule made) does not say where on the line its secret stands
  if (shown === '' && !quoted && normaliseText(nodeId).split(' ').length !== raw.split(' ').length) return line;
  const snmp = normaliseText(maskSecretWords(lineText, { snmp: true }));
  if (!quoted) return snmp.includes(SECRET_MASK) ? snmp : normaliseText(`${shown} ${SECRET_MASK}`);
  return maskedByAll(raw, [line, snmp], raw[shown.length] === ' ' ? shown.length + 1 : shown.length);
}

/**
 * Message as fingerprinted: whitespace collapsed and digit runs ignored, so a
 * count or other number in the message does not open a new alert when it
 * changes.
 */
function normaliseMessage(message: string): string {
  return normaliseText(message).replace(/\d+/g, '#');
}

/**
 * The text whose sha256 is a result's `primaryLocationLineHash` (before the
 * occurrence suffix): the rule id, the normalised message, the reported line
 * as fingerprinted (left out for an `absent` finding; the node id when the
 * line is missing or blank) and the fingerprint path. The SARIF builder hashes
 * exactly this; it is exported so masking checks read what is hashed.
 * @internal
 */
export function sarifHashInput(result: RuleResult, lines: readonly string[] | undefined, fpPath: string): string {
  const lineText = result.loc ? lines?.[result.loc.startLine] : undefined;
  const where = result.absent
    ? ''
    : lineText !== undefined && lineText.trim() !== ''
      ? fingerprintLine(lineText, result.nodeId)
      : normaliseText(result.nodeId);
  return `${result.ruleId}\n${normaliseMessage(result.message)}\n${where}\n${fpPath}`;
}

/**
 * Builds SARIF results for one file. Each result carries a
 * `primaryLocationLineHash` partial fingerprint derived from the rule id, the
 * normalised message, the normalised text of the reported line (with its
 * secret words masked, so the hash neither depends on nor confirms a secret)
 * and the relative file path, so alerts survive line shifts and absolute-path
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
  sourceText: string | undefined,
  ruleIndexById: Map<string, number>,
  options: SarifOptions,
  suppressed: SuppressedResult[] = []
) {
  const uri = toUri(filePath, options);
  const fpPath = fingerprintPath(filePath, options);
  const lines = sourceText?.split(/\r\n|\r|\n/);
  const occurrences = new Map<string, number>();

  const items: Array<{ result: RuleResult; suppression?: SuppressionInfo }> = [
    ...results
      .filter((result) => options.includePassed || !result.passed)
      .map((result) => ({ result })),
    ...suppressed,
  ];

  const hashes = items.map(({ result }) =>
    createHash('sha256').update(sarifHashInput(result, lines, fpPath)).digest('hex').slice(0, 32)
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
    options.sourceText,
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
        // Include IP summary in properties if available
        ...(ipSummary && {
          properties: {
            ipSummary,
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
  const allSarifResults = fileResults.flatMap(({ filePath, results, content, suppressed }) =>
    buildSarifResults(results, filePath, content, ruleIndexById, options, suppressed)
  );

  // Files that were not scanned are reported as tool execution notifications
  const skippedNotifications = fileResults
    .filter((fr) => fr.skipped)
    .map((fr) => ({
      level: 'error',
      message: {
        text: `Skipped ${
          options.relativePaths
            ? relative(options.baseDir ?? process.cwd(), fr.filePath)
            : fr.filePath
        }: ${fr.skipped?.reason ?? 'not scanned'}. Re-run with --vendor <vendor>.`,
      },
    }));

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
        ...(skippedNotifications.length > 0 && {
          invocations: [
            {
              executionSuccessful: false,
              toolExecutionNotifications: skippedNotifications,
            },
          ],
        }),
        // Include aggregated IP summary in properties if available
        ...(aggregatedIpSummary && {
          properties: {
            ipSummary: aggregatedIpSummary,
          },
        }),
      },
    ],
  };

  return report;
}
