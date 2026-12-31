declare const __VERSION__: string;
declare const __CORE_VERSION__: string;
declare const __RULES_VERSION__: string;

import { Command } from 'commander';
import {
  SchemaAwareParser,
  RuleEngine,
  RuleSet,
  SentriflowError,
  MAX_CONFIG_SIZE,
  getVendor,
  getAvailableVendors,
  extractIPSummary,
  assertValidPolicy,
  buildPolicyImpact,
  filterIPSummary,
  formatConsistency,
  formatConsistencyPolicy,
  layoutMembersFromMatches,
  REPOSITORY_LAYOUT_FILE,
  ConsistencyPolicyError,
  InputValidationError,
} from '@sentriflow/core';
import type { ConsistencyReport, VendorSchema } from '@sentriflow/core';
import type { IRule, RuleResult, Tag } from '@sentriflow/core';
import { readFile } from 'fs/promises';
import { statSync } from 'fs';
import { basename } from 'path';
import { isMainThread, parentPort, workerData } from 'worker_threads';
import { buildSarif, buildMultiFileSarif, maskedLinesOf, type FileResults } from './src/sarif';
import {
  AssessmentReportError,
  readReportArguments,
  resolveReportRequest,
  saveAssessmentReport,
} from './src/assessmentReport';
import { scanProvenance, withHumanProvenance } from './src/provenance';
import { formatHuman, formatMultiFileHuman } from './src/human';
import {
  assertHierarchyInventory,
  directoryConsistency,
  directoryConsistencyPolicy,
  directoryGroupingAdvice,
  formatDirectoryGroupingAdvice,
  formatDirectoryPolicyImpact,
  loadConsistencyPolicy,
  formatDirectoryPeerPolicy,
  serializePolicyResult,
  parsePeerGrouping,
  readPeerGroupArgument,
  resolvePeerGrouping,
  type PolicyResult,
  readConsistencyPolicyArgument,
  readValidationArgument,
  policyChecks,
  formatPolicyChecks,
  resolveConsistencyPolicyArgument,
} from './src/consistency';
import {
  formatLayoutSummary, layoutGrouping, layoutSummary, loadScanLayout, readLayoutArgument,
} from './src/repositoryLayout';
import { compareScans, formatComparison } from './src/compareScans';
import { formatParseWarnings, partialScanInfo } from './src/parseWarnings';
import {
  resolveRules,
  resolveKnownRuleIds,
  findConfigFile,
  mergeDirectoryOptions,
  loadConfigFile,
  type DirectoryConfig,
  type ResolveOptions,
} from './src/config';
import { validateInputFilePath } from './src/security/pathValidator';
import {
  normalizeExtensions,
  resolveVersion,
  parseFailOn,
  parseFormat,
  parseListFormat,
  shouldFail,
  CORE_PACKAGE_JSON,
  RULES_PACKAGE_JSON,
  OUTPUT_FORMATS,
  LIST_FORMATS,
} from './src/cliOptions';
import type { FailOnLevel, ListFormat, OutputFormat } from './src/cliOptions';
import {
  scanDirectory,
  validateDirectoryPath,
  DEFAULT_CONFIG_EXTENSIONS,
  validateRegexPattern,
} from './src/scanner/DirectoryScanner';
import {
  readStdin,
  validateStdinArgument,
  isStdinRequested,
} from './src/loaders/stdin';
import { loadCliSuppressions, printSuppressionSummary, suppressedToJson } from './src/suppressions';
import type { CliSuppressor } from './src/suppressions';
import { loadPlugins, pluginRequestsFromEnv } from './src/plugins';
import { registerSanitizeCommand } from './src/sanitize';
import { VENDOR_HINT, registerVersionCommand, runtimeVersions, withVendorHint } from './src/versionInfo';
import { builtInRuleIds } from '@sentriflow/rules-default';
import type { PackLoaderPlugin } from './src/plugins';
import { redactPaths } from './src/errorText';
import {
  createScanTotals,
  detectVendorForFile,
  recordOutcome,
  scanOneFile,
  scanText,
} from './src/scanFile';
import type { ScanSettings, ScanTotals, SkippedRuleScan } from './src/scanFile';
import { parseJobs, resolveJobs, workersForScan } from './src/parallel/jobs';
import type { JobsOption } from './src/parallel/jobs';
import { captureOutput, printCaptured } from './src/parallel/capture';
import { scanInWorkers } from './src/parallel/pool';
import { SCAN_WORKER_MARKER, isScanWorkerInit, ruleFingerprint } from './src/parallel/protocol';
import type { ScanWorkerInit } from './src/parallel/protocol';
import { runScanWorker } from './src/parallel/worker';
import { ChangedFilesError, filterToChanged, getChangedFiles } from './src/changedFiles';
import { InventoryError, reconcileScannedInventory, formatInventoryCoverage, loadInventory } from './src/scanInventory';
import type { InventoryDevice, InventoryFreshnessPolicy, ScannedInventory } from './src/scanInventory';
import { exitAfterOutput, stdout } from './src/output';

/**
 * Enriched rule result with category and tags from the rule definition.
 * Used for JSON output to include rule metadata alongside results.
 */
interface EnrichedResult extends RuleResult {
  /** Rule category for grouping (e.g., 'authentication', 'routing') */
  category?: string | string[];
  /** Typed tags for multi-dimensional rule categorization */
  tags: Tag[];
}

/**
 * Enriches rule results with category and tags from the corresponding rule definitions.
 * @param results - Array of rule results from the engine
 * @param rules - Array of rule definitions to lookup metadata
 * @returns Array of enriched results with category and tags
 */
function enrichResultsWithRuleMetadata(
  results: RuleResult[],
  rules: IRule[]
): EnrichedResult[] {
  const ruleMap = new Map(rules.map((r) => [r.id, r]));
  return results.map((result) => {
    const rule = ruleMap.get(result.ruleId);
    return {
      ...result,
      category: rule?.category,
      tags: rule?.metadata.tags ?? [],
    };
  });
}

/** Number of files skipped because auto-detection found no supported vendor. */
let undetectedVendorFiles = 0;

/**
 * Auto-detect the vendor for a file. Never falls back silently to Cisco IOS:
 * when nothing matches, warns on stderr (naming the file), counts the file as
 * skipped (the run then exits with code 2) and returns a null vendor.
 */
function autoDetectVendor(
  content: string,
  label: string,
  quiet: boolean,
  explainVendor = false,
): { vendor: VendorSchema | null; reason: string } {
  const detected = detectVendorForFile(content, label, quiet, explainVendor);
  if (!detected.vendor) undetectedVendorFiles++;
  return detected;
}

interface FileScanContext {
  settings: ScanSettings;
  rules: IRule[];
  suppressor: CliSuppressor;
  /** Worker count from --jobs (1 = serial). */
  jobs: number;
  /** Print "[i/N] Scanning: <file>" before each file (directory mode with --progress). */
  progress: boolean;
  /** Data a scan worker needs to rebuild the same rules, plugins and suppressions. */
  workerInit: () => ScanWorkerInit;
}

/**
 * Scans files for a directory or multi-file run, serially or in worker
 * threads. Outcomes are recorded, and the output printed while each
 * file was scanned is printed (see src/parallel/capture.ts), in input order
 * either way, so output does not depend on --jobs.
 */
async function scanFiles(inputs: readonly string[], ctx: FileScanContext): Promise<ScanTotals> {
  const totals = createScanTotals();
  const announce = (i: number, input: string): void => {
    if (ctx.progress) {
      console.error(`[${i + 1}/${inputs.length}] Scanning: ${basename(input)}`);
    }
  };

  const workers = workersForScan(ctx.jobs, inputs.length);
  if (workers > 1) {
    try {
      const result = await scanInWorkers({
        inputs,
        workers,
        workerEntry: new URL(import.meta.url),
        init: ctx.workerInit(),
        onOutcome: (i, outcome, output) => {
          announce(i, inputs[i] ?? outcome.fileResult.filePath);
          printCaptured(output);
          ctx.suppressor.count(outcome.fileResult.suppressed ?? []);
          recordOutcome(totals, outcome);
        },
      });
      if (result.status === 'done') {
        undetectedVendorFiles += totals.undetected;
        return totals;
      }
      console.error(
        `Note: parallel scanning is unavailable (${redactPaths(result.reason)}); scanning with --jobs 1.`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`Error: parallel scan failed: ${redactPaths(msg)}. Re-run with --jobs 1.`);
      await exitAfterOutput(2);
    }
  }

  // One rule list per vendor, so the engine builds its index once per vendor
  const engine = new RuleEngine();
  const ruleSet = new RuleSet(ctx.rules);
  for (let i = 0; i < inputs.length; i++) {
    const input = inputs[i];
    if (input === undefined) continue;
    announce(i, input);
    // Captured and printed like a worker's output, so it is the same for any --jobs.
    const { value: outcome, output } = await captureOutput(() =>
      scanOneFile(input, ctx.settings, ruleSet, engine, ctx.suppressor)
    );
    printCaptured(output);
    recordOutcome(totals, outcome);
  }
  undetectedVendorFiles += totals.undetected;
  return totals;
}

/** Exit with code 2 (after the report is flushed) if any file was skipped for undetectable vendor. */
async function exitIfVendorUndetected(): Promise<void> {
  if (undetectedVendorFiles > 0) {
    await exitAfterOutput(2);
  }
}

const program = new Command();
let reportArguments: ReturnType<typeof readReportArguments>;
let validationArgument: string | undefined;
let peerGroupArgument: string | undefined;
let layoutArgument: ReturnType<typeof readLayoutArgument>;
let consistencyPolicyArgument: ReturnType<typeof readConsistencyPolicyArgument>;

const cliVersion = resolveVersion(typeof __VERSION__ !== 'undefined' ? __VERSION__ : undefined);
const coreVersion = resolveVersion(
  typeof __CORE_VERSION__ !== 'undefined' ? __CORE_VERSION__ : undefined,
  CORE_PACKAGE_JSON
);
const bundledRulesVersion = resolveVersion(
  typeof __RULES_VERSION__ !== 'undefined' ? __RULES_VERSION__ : undefined,
  RULES_PACKAGE_JSON
);

/** Pack loaders registered by plugins (filled in before the command line is parsed). */
let pluginPackLoaders: PackLoaderPlugin[] = [];

/** Plugins requested by SENTRIFLOW_PLUGINS (scan workers load the same ones). */
const pluginRequests = pluginRequestsFromEnv(process.env);

program
  .name('sentriflow')
  .description(`SentriFlow Network Configuration Validator, version ${cliVersion}`)
  .version(cliVersion)
  .configureOutput({ outputError: (str, write) => write(withVendorHint(str)) })
  .argument('[files...]', 'Path(s) to configuration file(s) (supports multiple files)')
  .option('--ast', 'Output the AST instead of rule results')
  .option('--provenance', 'Include scan versions, selected rules and policy in reports')
  .option('--report <directory>', 'Save a local assessment report alongside ordinary scan output')
  .option('--report-format <format>', 'Assessment files to save (html, xlsx, or html,xlsx; default html)')
  .option('--report-audience <audience>', 'Assessment audience (internal, executive, or anonymised; default internal)')
  .option('--report-scope <scope>', 'Saved report content: complete, security, or consistency')
  .option('--report-title <title>', 'Custom title for an internal assessment')
  .option(
    '-f, --format <format>',
    `Output format (${OUTPUT_FORMATS.join(', ')})`,
    (val: string): OutputFormat => {
      try {
        return parseFormat(val);
      } catch (e) {
        console.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(2);
      }
    },
    'json' as OutputFormat
  )
  .option(
    '--fail-on <level>',
    'Exit 1 only if a failed rule is at or above this severity: error, warning, info, never (exit codes: 0 ok, 1 findings, 2 error)',
    (val: string): FailOnLevel => {
      try {
        return parseFailOn(val);
      } catch (e) {
        console.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(2);
      }
    },
    'error' as FailOnLevel
  )
  .option(
    '--gate-rule <id>',
    'Apply the exit-code 1 threshold to this rule only (repeatable, requires an explicit --vendor)',
    (id: string, ids: string[]) => [...ids, id.trim().toUpperCase()],
    [] as string[]
  )
  .option('-q, --quiet', 'Only output failures (suppress passed results)')
  .option(
    '--include-passed',
    'Include passed results in SARIF output (omitted by default)'
  )
  .option('-c, --config <path>', 'Path to config file (default: auto-detect)')
  .option('--no-config', 'Ignore config file')
  .option('-r, --rules <path>', 'Additional rules file to load (legacy)')
  .option(
    '--pack <path...>',
    'Path(s) to rule pack(s) (JS/TS modules, or formats a plugin handles)'
  )
  .option(
    '--strict-packs',
    'Deprecated no-op: explicit --pack/--json-rules sources that fail to load always exit 2'
  )
  .option(
    '--json-rules <path...>',
    'Path(s) to JSON rules file(s), can specify multiple'
  )
  .option('-d, --disable <ids>', 'Comma-separated rule IDs to disable', (val) =>
    val.split(',')
  )
  .option(
    '--suppressions <path>',
    'Suppression file (default: .sentriflow-suppressions.json in the current directory)'
  )
  .option('--no-suppressions', 'Ignore inline sentriflow-disable comments and the suppression file')
  .option('--list-rules', 'List all active rules and exit')
  .option('--list-categories', 'List all rule categories with counts and exit')
  .option(
    '--category <category>',
    'Filter rules by category (use with --list-rules)'
  )
  .option(
    '--list-format <format>',
    `Output format for --list-rules (${LIST_FORMATS.join(', ')})`,
    (val: string): ListFormat => {
      try {
        return parseListFormat(val);
      } catch (e) {
        console.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(2);
      }
    },
    'table' as ListFormat
  )
  .option('--relative-paths', 'Use relative paths in SARIF output')
  .option(
    '--allow-external',
    'Allow reading files outside the current directory (use with caution)'
  )
  .option(
    '-v, --vendor <vendor>',
    `Vendor type (${getAvailableVendors().join(', ')}, auto). With auto, files whose vendor cannot be detected are skipped (exit code 2)`,
    'auto'
  )
  .option('--explain-vendor', 'Show vendor auto-detection evidence on stderr')
  .option('--list-vendors', 'List all supported vendors and exit')
  .option('-D, --directory <path>', 'Scan all config files in a directory')
  .option('--layout <path>', 'Use repository layout JSON for -D exclusions and peer groups (default: .sentriflow-layout.json at the scan root)')
  .option('--no-layout', 'Ignore the scan root repository layout (also disabled by --no-config)')
  .option('--consistency', 'Compare peer settings by platform in a directory (advisory, human or JSON)')
  .option('--validate-policy <file>', 'Check a v1, v2 or v3 consistency policy without scanning captures (human or JSON)')
  .option('--consistency-policy <file>', 'Enforce expected settings across platforms, peer groups or policy members (implies --consistency)')
  .option('--peer-group-by <method>', 'Group peers by platform, directory, hostname, site, role, site-role or inventory (implies --consistency)')
  .option('--inventory <path>', 'Report directory scan coverage against a JSON device inventory (JSON or human output)')
  .option('--inventory-max-age-hours <hours>', 'Report captures older than this many hours (with --inventory)')
  .option(
    '-R, --recursive',
    'Scan directories recursively (use with --directory)'
  )
  .option(
    '--glob <pattern>',
    'Glob pattern overriding the extension filter (e.g., "*.cfg")',
    (val) => val
  )
  .option(
    '--extensions <exts>',
    `File extensions to include (comma-separated, default: ${DEFAULT_CONFIG_EXTENSIONS.slice(
      0,
      5
    ).join(',')},...; leading dot optional)`,
    normalizeExtensions
  )
  .option(
    '--exclude <patterns>',
    'Exclude patterns (comma-separated glob patterns)',
    (val) => val.split(',')
  )
  .option(
    '--exclude-pattern <pattern...>',
    'Regex pattern(s) to exclude files (JavaScript regex syntax, can specify multiple)'
  )
  .option(
    '--max-depth <number>',
    'Maximum recursion depth for directory scanning (use with -R)',
    (val) => parseInt(val, 10)
  )
  .option('--progress', 'Show progress during directory scanning')
  .option(
    '--jobs <n|auto>',
    'Scan files in N worker threads for directory and multi-file scans (auto: one per CPU core, at most 8; default 1). Output is identical for any value',
    (val: string): JobsOption => {
      try {
        return parseJobs(val);
      } catch (e) {
        console.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
        process.exit(2);
      }
    },
    1 as JobsOption
  )
  .option(
    '--changed-only [git-ref]',
    'With --directory: scan only files changed since the merge base with git-ref (default origin/HEAD, else HEAD), including uncommitted and untracked files'
  )
  .option('--compare <baseline>', 'Compare findings for a candidate file against a baseline file (human or JSON output)')
  .option(
    '--filter-special-ips',
    'Filter out special IP ranges (loopback, multicast, reserved, broadcast) from IP summary'
  )
  .action(async (files: string[], options) => {
    try {
      if (validationArgument !== undefined || options.validatePolicy !== undefined) {
        const allowed = new Set(['validatePolicy', 'format', 'quiet', 'allowExternal']);
        const otherOptions = program.options.some(option => {
          const name = option.attributeName();
          return program.getOptionValueSource(name) === 'cli' && !allowed.has(name) && !(name === 'config' && options.config === false);
        });
        if (validationArgument === undefined || validationArgument !== options.validatePolicy || files.length ||
            otherOptions || options.format === 'sarif' || consistencyPolicyArgument !== undefined || reportArguments || peerGroupArgument) {
          throw new InventoryError('Use --validate-policy <file> on its own with human or JSON output. For directory scans use --consistency-policy.');
        }
        const document = await loadConsistencyPolicy(validationArgument, options.allowExternal ? undefined : [process.cwd()]);
        const policyValidation = policyChecks(document);
        await stdout().writeLine(options.format === 'human'
          ? formatPolicyChecks(policyValidation) : JSON.stringify({ policyValidation }));
        return exitAfterOutput(policyValidation.valid ? 0 : 2);
      }
      if (layoutArgument !== options.layout) throw new InventoryError('Provide --layout or --no-layout as a standalone option');
      if (layoutArgument !== undefined && (!options.directory || files.length > 0 ||
          options.listVendors || options.listRules || options.listCategories)) {
        throw new InventoryError('--layout and --no-layout require a directory scan (-D) without positional files');
      }
      const assessmentRequest = resolveReportRequest(reportArguments, options);
      const consistencyPolicyPath = resolveConsistencyPolicyArgument(consistencyPolicyArgument, options.consistencyPolicy);
      if (assessmentRequest && (options.ast || options.compare !== undefined || options.changedOnly !== undefined ||
          options.listVendors || options.listRules || options.listCategories || (!options.directory && files.length === 0))) {
        throw new AssessmentReportError('--report requires a full rule scan of files, a directory, or standard input');
      }
      if (options.compare !== undefined &&
        (files.length !== 1 || files[0] === '-' || options.compare === '-' || options.directory ||
          options.changedOnly !== undefined || options.ast || options.listVendors || options.listRules ||
          options.listCategories || options.format === 'sarif')) {
        console.error('Error: --compare takes one baseline and one candidate file, with human or JSON output.');
        return exitAfterOutput(2);
      }
      const gateRuleIds = new Set<string>(options.gateRule);
      if (gateRuleIds.size && (options.ast || options.listVendors || options.listRules || options.listCategories)) {
        console.error('Error: --gate-rule requires a rule scan.');
        return exitAfterOutput(2);
      }
      if (peerGroupArgument !== options.peerGroupBy) {
        throw new InventoryError('Provide --peer-group-by as a standalone option');
      }
      const explicitGrouping = peerGroupArgument === undefined ? undefined : parsePeerGrouping(peerGroupArgument);
      const consistencyRequested = options.consistency || consistencyPolicyPath !== undefined || explicitGrouping !== undefined;
      if (consistencyRequested && (!options.directory || files.length > 0 || options.changedOnly !== undefined ||
          options.ast || options.format === 'sarif' || options.listVendors || options.listRules || options.listCategories)) {
        const flag = consistencyPolicyPath !== undefined ? '--consistency-policy'
          : explicitGrouping !== undefined ? '--peer-group-by' : '--consistency';
        throw new InventoryError(`${flag} requires a directory scan (-D) with human or JSON output`);
      }
      const reportNeedsConsistency = assessmentRequest?.scope === 'complete' || assessmentRequest?.scope === 'consistency';
      if (reportNeedsConsistency && (!options.directory || files.length > 0)) {
        throw new AssessmentReportError(`--report-scope ${assessmentRequest.scope} requires a directory scan (-D) without positional files`);
      }
      const collectConsistency = consistencyRequested || reportNeedsConsistency;
      if (options.inventoryMaxAgeHours !== undefined && options.inventory === undefined) {
        throw new InventoryError('--inventory-max-age-hours requires --inventory');
      }
      if (options.inventory !== undefined && (!options.directory || files.length > 0 ||
          options.listVendors || options.listRules || options.listCategories)) {
        throw new InventoryError('--inventory requires a directory scan (-D) without positional files');
      }
      if (options.inventory !== undefined && (options.ast || options.format === 'sarif')) {
        throw new InventoryError('--inventory requires a rule scan with JSON or human output');
      }

      // List vendors mode
      if (options.listVendors) {
        console.log('Supported vendors:\n');
        for (const vendorId of getAvailableVendors()) {
          const vendor = getVendor(vendorId);
          const braceInfo = vendor.useBraceHierarchy
            ? '(brace-based)'
            : vendor.braceFormatLine
              ? '(indentation- or brace-based)'
              : '(indentation-based)';
          console.log(`  ${vendorId.padEnd(16)} - ${vendor.name} ${braceInfo}`);
        }
        console.log(
          `\n  auto             - Auto-detect vendor from config content (default).\n` +
            `                     If no vendor is recognised the file is skipped with a warning\n` +
            `                     and the run exits with code 2; pass -v <vendor> to force one.\n` +
            `                     Cisco ASA, IOS-XR and Dell OS9 are not yet supported.`
        );
        console.log(`\nUse: sentriflow --vendor <vendor> <file>`);
        return;
      }

      // Resolve vendor early for rule filtering
      let vendorId: string | undefined;
      if (options.vendor !== 'auto') {
        try {
          getVendor(options.vendor); // Validate vendor
          vendorId = options.vendor;
        } catch {
          // Invalid vendor will be caught later during scanning
        }
      }

      if (gateRuleIds.size && !vendorId) {
        console.error('Error: --gate-rule requires an explicit supported --vendor.');
        return exitAfterOutput(2);
      }

      // SEC-011: Enforce CWD boundary by default (use --allow-external to bypass)
      const workingDir = process.cwd();
      const allowedBaseDirs = options.allowExternal ? undefined : [workingDir];
      const consistencyPolicy = consistencyPolicyPath === undefined
        ? undefined
        : await loadConsistencyPolicy(consistencyPolicyPath, allowedBaseDirs);
      if (consistencyPolicy) assertValidPolicy(consistencyPolicy);
      const configuredGrouping = resolvePeerGrouping(explicitGrouping, consistencyPolicy);
      let inventory: InventoryDevice[] | undefined;
      let inventoryFreshness: InventoryFreshnessPolicy | undefined;
      if (options.inventory !== undefined) {
        if (options.inventoryMaxAgeHours !== undefined) {
          const maxAgeMs = Number(options.inventoryMaxAgeHours) * 3_600_000;
          if (!options.inventoryMaxAgeHours.trim() || !Number.isFinite(maxAgeMs) || maxAgeMs < 0) {
            throw new InventoryError('--inventory-max-age-hours must be a finite, non-negative number of hours');
          }
          inventoryFreshness = { now: new Date(), maxAgeMs };
        }
        const validation = validateInputFilePath(options.inventory, MAX_CONFIG_SIZE, allowedBaseDirs);
        if (!validation.valid || !validation.canonicalPath) {
          throw new InventoryError(`--inventory: ${redactPaths(validation.error ?? 'invalid inventory path')}`);
        }
        const includeSiteRole = configuredGrouping !== undefined || (consistencyRequested ? 'advisory' : false);
        inventory = loadInventory(validation.canonicalPath, collectConsistency, includeSiteRole);
        assertHierarchyInventory(consistencyPolicy, inventory);
      }

      // FR-003: Validate and compile regex exclusion patterns at startup
      const excludePatterns: RegExp[] = [];
      if (options.excludePattern) {
        for (const pattern of options.excludePattern) {
          const result = validateRegexPattern(pattern);
          if (!result.valid) {
            console.error(`Error: Invalid regex pattern '${pattern}'`);
            console.error(`  ${result.error}`);
            process.exit(2);
          }
          excludePatterns.push(result.regex!);
        }
      }

      // Resolve rules from config + CLI options
      // ADR 0008: config is only auto-loaded from the working directory,
      // never relative to the scanned path.
      const configSearchDir = workingDir;
      // Plain data, so scan workers (--jobs) can rebuild the same rules from it.
      const ruleSources: Omit<ResolveOptions, 'packLoaders' | 'pluginOptions'> = {
        configPath: options.config,
        noConfig: options.config === false, // --no-config sets this to false
        rulesPath: options.rules,
        packPaths: options.pack, // JS/TS packs, or formats a plugin loader handles
        strictPacks: options.strictPacks, // Deprecated no-op (fail-closed is the default)
        jsonRulesPaths: options.jsonRules, // JSON rules files
        disableIds: options.disable ?? [],
        vendorId,
        cwd: configSearchDir,
        allowedBaseDirs, // SEC-011: Pass allowed base dirs for rule file validation
      };
      // One object for both calls, so each config, pack and rules file loads once
      const resolveOptions: ResolveOptions = {
        ...ruleSources,
        packLoaders: pluginPackLoaders,
        pluginOptions: options,
      };
      const rules = await resolveRules(resolveOptions);
      if (gateRuleIds.size) {
        const activeIds = new Set(rules.map((rule) => rule.id.toUpperCase()));
        const inactiveIds = [...gateRuleIds].filter((id) => !activeIds.has(id));
        if (inactiveIds.length) {
          console.error(`Error: --gate-rule requires active rule IDs for ${vendorId}. Unknown or inactive: ${inactiveIds.join(', ')}.`);
          return exitAfterOutput(2);
        }
      }

      // Load config file for additional options (filterSpecialIps)
      // CLI option takes precedence over config file
      let filterSpecialIps = options.filterSpecialIps ?? false;
      if (!options.filterSpecialIps && options.config !== false) {
        const configPath = options.config ?? findConfigFile(configSearchDir);
        if (configPath) {
          try {
            const config = await loadConfigFile(configPath, allowedBaseDirs);
            if (config.filterSpecialIps) {
              filterSpecialIps = true;
            }
          } catch {
            // Config loading may fail, already handled by resolveRules
          }
        }
      }

      // List categories mode
      if (options.listCategories) {
        const counts = new Map<string, number>();

        for (const rule of rules) {
          const cats = Array.isArray(rule.category)
            ? rule.category
            : [rule.category ?? 'uncategorized'];
          for (const cat of cats) {
            counts.set(cat, (counts.get(cat) ?? 0) + 1);
          }
        }

        // Sort by count descending
        const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]);

        console.log('CATEGORY              COUNT');
        console.log('─'.repeat(35));
        for (const [cat, count] of sorted) {
          console.log(`${cat.padEnd(22)}${count}`);
        }
        console.log('─'.repeat(35));
        console.log(`TOTAL                 ${rules.length}`);
        return;
      }

      // List rules mode
      if (options.listRules) {
        // Apply category filter if specified
        let filteredRules = rules;
        if (options.category) {
          filteredRules = rules.filter((r) => {
            const cats = Array.isArray(r.category)
              ? r.category
              : [r.category];
            return cats.includes(options.category);
          });
        }

        // Output based on format
        if (options.listFormat === 'json') {
          const output = filteredRules.map((r) => ({
            id: r.id,
            category: r.category,
            vendor: r.vendor,
            level: r.metadata.level,
            obu: r.metadata.obu,
            description: r.metadata.description,
            tags: r.metadata.tags,
          }));
          console.log(JSON.stringify(output, null, 2));
        } else if (options.listFormat === 'csv') {
          console.log('id,category,vendor,level,obu,description');
          for (const rule of filteredRules) {
            const cat = Array.isArray(rule.category)
              ? rule.category.join(';')
              : (rule.category ?? '');
            const vendor = Array.isArray(rule.vendor)
              ? rule.vendor.join(';')
              : (rule.vendor ?? 'common');
            const desc = (rule.metadata.description ?? '').replace(/"/g, '""');
            console.log(
              `"${rule.id}","${cat}","${vendor}","${rule.metadata.level}","${rule.metadata.obu}","${desc}"`
            );
          }
        } else {
          // Table format (default)
          console.log(
            'ID                CATEGORY              VENDOR          LEVEL    OBU'
          );
          console.log('─'.repeat(85));
          for (const rule of filteredRules) {
            const cat = Array.isArray(rule.category)
              ? rule.category[0] ?? 'general'
              : (rule.category ?? 'general');
            const vendor = Array.isArray(rule.vendor)
              ? rule.vendor[0] ?? 'common'
              : (rule.vendor ?? 'common');
            console.log(
              `${rule.id.padEnd(18)}${cat.padEnd(22)}${vendor.padEnd(16)}${rule.metadata.level.padEnd(9)}${rule.metadata.obu}`
            );
          }
          console.log('─'.repeat(85));
          console.log(`Total: ${filteredRules.length} rules`);

          if (options.category) {
            console.log(`Filtered by category: ${options.category}`);
          }
        }

        const configFile = findConfigFile(configSearchDir);
        if (configFile && options.listFormat === 'table') {
          console.log(`\nConfig file: ${configFile}`);
        }
        return;
      }

      // inline + file-based suppressions (shared with VS Code)
      // ADR 0008: the default file is only looked up in the working directory.
      const suppressionOption: string | boolean | undefined = options.ast
        ? false
        : options.suppressions;
      const runStartedAt = Date.now(); // scan workers judge suppression expiry at the same instant
      // Inline directives naming none of these ids are reported (every vendor, before disables)
      const knownRuleIds = await resolveKnownRuleIds(resolveOptions);
      const {
        suppressor,
        warnings: suppressionWarnings,
        notice: suppressionNotice,
      } = loadCliSuppressions({
        option: suppressionOption,
        cwd: workingDir,
        allowedBaseDirs,
        now: new Date(runStartedAt),
        onWarning: (w) => console.error(`Warning: ${w}`),
        knownRuleIds,
      });
      if (suppressionNotice) console.error(suppressionNotice);
      for (const w of suppressionWarnings) console.error(`Warning: ${w}`);

      const provenanceFor = (selected: readonly IRule[]) => options.provenance ? scanProvenance({
        cliVersion,
        coreVersion,
        bundledRulesVersion,
        vendor: options.vendor,
        failOn: options.failOn,
        ...(gateRuleIds.size && { gateRuleIds: [...gateRuleIds].sort() }),
        configMode: options.config === false ? 'disabled' : options.config ? 'explicit' : 'discovered',
      }, selected) : undefined;

      const saveReport = async (
        files: readonly FileResults[],
        selected: readonly IRule[],
        root = workingDir,
        inventory?: ScannedInventory,
        discoveryWarnings?: number,
        consistency?: ConsistencyReport,
        policyResult?: PolicyResult,
        hierarchyPaths?: ReadonlyMap<string, string>,
        layout?: ReturnType<typeof layoutSummary>,
      ): Promise<void> => {
        if (!assessmentRequest) return;
        const maxAgeHours = inventoryFreshness && inventoryFreshness.maxAgeMs / 3_600_000;
        await saveAssessmentReport(assessmentRequest, {
          files, rules: selected, root, inventory, discoveryWarnings, maxAgeHours, consistency, policyResult, hierarchyPaths,
          groupBy: layout?.applied === 'peers' ? 'inventory' : configuredGrouping,
          layoutExcluded: layout?.counts.excluded,
          layoutGroupBy: layout?.applied === 'peers' ? layout.groupBy : undefined,
          version: cliVersion, beganAt: runStartedAt,
        });
      };

      if (options.compare !== undefined) {
        const { report, candidateFailures, selectedRules } = await compareScans({
          baseline: options.compare,
          candidate: files[0]!,
          vendor: options.vendor,
          quiet: !!options.quiet,
          explainVendor: !!options.explainVendor,
          allowedBaseDirs,
          suppressor,
          rulesFor: (vendor) => gateRuleIds.size ? Promise.resolve(rules) : resolveRules({ ...resolveOptions, vendorId: vendor.id }),
        });
        const provenance = provenanceFor(selectedRules);
        if (options.format === 'human') await stdout().writeLine(withHumanProvenance(formatComparison(report), provenance));
        else await stdout().writeJson({ ...report, ...(provenance && { provenance }) });
        printSuppressionSummary(suppressor);
        if (!report.delta) return exitAfterOutput(2);
        if (shouldFail(candidateFailures, options.failOn, gateRuleIds)) return exitAfterOutput(1);
        return;
      }

      // worker count for directory and multi-file scans
      const jobs = resolveJobs(options.jobs as JobsOption);
      const fileScanContext = (mode: ScanSettings['mode']): FileScanContext => {
        const settings: ScanSettings = {
          mode,
          vendor: options.vendor,
          quiet: !!options.quiet,
          ...(options.explainVendor && { explainVendor: true }),
          filterSpecialIps,
          checkPassedValues: assessmentRequest !== undefined,
          consistency: collectConsistency,
          ...(consistencyPolicy?.version === 3 && { verifyConsistencyVendor: true }),
          allowedBaseDirs,
          ...(options.format === 'sarif' && {
            maskedLines: options.includePassed ? ('all' as const) : ('failed' as const),
          }),
        };
        return {
          settings,
          rules,
          suppressor,
          jobs,
          progress: mode === 'directory' && !!options.progress,
          workerInit: () => ({
            marker: SCAN_WORKER_MARKER,
            cliVersion,
            pluginRequests,
            pluginOptions: { ...options },
            resolve: ruleSources,
            suppressions: {
              option: suppressionOption,
              cwd: workingDir,
              allowedBaseDirs,
              now: runStartedAt,
            },
            knownRuleIds: [...knownRuleIds],
            settings,
            // Only JSON output and SARIF with --include-passed show passed results
            keepPassed: options.format === 'json' || !!options.includePassed,
            ruleFingerprint: ruleFingerprint(rules),
          }),
        };
      };

      const reportUndetectedScan = async (file: string, reason: string): Promise<never> => {
        const provenance = provenanceFor([]);
        const outcome: FileResults = { filePath: file, results: [], skipped: { reason } };
        if (!options.ast) {
          if (options.format === 'sarif') {
            await stdout().writeJson(buildMultiFileSarif(
              [outcome],
              [],
              { relativePaths: options.relativePaths, baseDir: workingDir, provenance }
            ));
          } else if (options.format === 'human') {
            if (provenance) {
              await stdout().writeLine(withHumanProvenance(formatHuman([], file, { skipReason: reason }), provenance));
            }
          } else {
            await stdout().writeJson({
              file,
              vendor: null,
              skipped: true,
              skipReason: reason,
              ...(provenance && { provenance }),
              results: [],
            });
          }
        }
        await saveReport([outcome], []);
        return exitAfterOutput(2);
      };

      const reportSkippedScan = async (
        file: string,
        vendor: VendorSchema,
        outcome: SkippedRuleScan,
        selected: readonly IRule[]
      ): Promise<never> => {
        const provenance = provenanceFor(selected);
        if (options.format === 'sarif') {
          await stdout().writeJson(buildSarif([], file, [], {
            relativePaths: options.relativePaths,
            baseDir: workingDir,
            skipped: outcome.skipped,
            warnings: outcome.warnings,
            provenance,
          }));
        } else if (options.format === 'human') {
          await stdout().writeLine(withHumanProvenance(formatHuman([], file, { skipReason: outcome.skipped.reason }), provenance));
        } else {
          await stdout().writeJson({
            file,
            vendor: { id: vendor.id, name: vendor.name },
            skipped: true,
            skipReason: outcome.skipped.reason,
            skipCode: outcome.skipped.code,
            warnings: outcome.warnings,
            ...(provenance && { provenance }),
            results: [],
          });
        }
        await saveReport([{ filePath: file, results: [], vendor, ...outcome }], selected);
        return exitAfterOutput(2);
      };

      // --changed-only selects files of a directory scan
      if (options.changedOnly !== undefined && !options.directory) {
        console.error(
          'Error: --changed-only works with --directory (-D); for single files, pass the changed files instead'
        );
        process.exit(2);
      }

      // Directory scanning mode
      if (options.directory) {
        // Validate directory path
        const dirValidation = validateDirectoryPath(
          options.directory,
          allowedBaseDirs
        );
        if (!dirValidation.valid) {
          if (dirValidation.error?.includes('outside allowed directories')) {
            console.error(
              `Error: Directory is outside project directory: ${options.directory}`
            );
            console.error(`Hint: Use --allow-external to bypass this check`);
          } else {
            console.error(`Error: ${dirValidation.error}`);
          }
          process.exit(2);
        }

        const canonicalDir = dirValidation.canonicalPath!;
        const layout = await loadScanLayout(canonicalDir, layoutArgument, options.config === false, allowedBaseDirs);
        const grouping = layoutGrouping(layout, configuredGrouping, consistencyPolicy, inventory !== undefined);
        const groupBy = grouping.peers ? 'inventory' : configuredGrouping;
        if (groupBy === 'inventory' && !grouping.peers && inventory === undefined && consistencyPolicy?.version !== 3 &&
            !(consistencyPolicy?.version === 2 && consistencyPolicy.grouping.members?.length)) {
          throw new InventoryError('Inventory grouping requires --inventory, version 2 policy members or a layout with groupBy');
        }

        // FR-005: Load directory config from config file
        let directoryConfig: DirectoryConfig | undefined;
        if (options.config !== false) {
          const configPath = options.config ?? findConfigFile(process.cwd());
          if (configPath) {
            try {
              const config = await loadConfigFile(configPath, allowedBaseDirs);
              directoryConfig = config.directory;
            } catch (err) {
              // Config loading failed - continue without config
              if (options.progress) {
                const msg = err instanceof Error ? err.message : 'Unknown error';
                console.error(`Warning: Failed to load config: ${msg}`);
              }
            }
          }
        }

        // FR-011: Merge CLI options with config file options
        const cliDirOptions = {
          recursive: options.recursive,
          extensions: options.extensions,
          exclude: options.exclude,
          excludePatterns: excludePatterns.length > 0 ? excludePatterns : undefined,
          maxDepth: options.maxDepth,
        };
        const mergedOptions = mergeDirectoryOptions(cliDirOptions, directoryConfig);

        // Scan directory for config files
        if (options.progress) {
          const recursive = mergedOptions.recursive ?? false;
          console.error(
            `Scanning directory: ${canonicalDir}${
              recursive ? ' (recursive)' : ''
            }`
          );
        }

        const scanResult = await scanDirectory(canonicalDir, {
          recursive: mergedOptions.recursive ?? false,
          patterns: options.glob ? [options.glob] : [],
          extensions: options.glob ? [] : mergedOptions.extensions ?? DEFAULT_CONFIG_EXTENSIONS,
          maxFileSize: MAX_CONFIG_SIZE,
          maxDepth: mergedOptions.maxDepth,
          allowedBaseDirs,
          exclude: mergedOptions.exclude ?? [],
          excludePatterns: mergedOptions.excludePatterns ?? [],
          layout,
        });
        if (layout) {
          const source = layout.automatic ? REPOSITORY_LAYOUT_FILE + ' (auto-discovered, use --no-layout to ignore)' : '--layout';
          console.error(`Using repository layout: ${source}. Paths skipped: ${scanResult.layoutExcluded?.length ?? 0} (each skipped folder counts once).`);
        }

        // Report scan errors (non-fatal)
        if (scanResult.errors.length > 0 && options.progress) {
          console.error(`\nWarnings during scan:`);
          for (const err of scanResult.errors) {
            console.error(`  ${err.path}: ${err.message}`);
          }
        }

        const noConfigurationFiles = scanResult.files.length === 0;
        if (noConfigurationFiles) {
          console.error(
            'No configuration files found in the specified directory.'
          );
          if (options.glob) {
            console.error(`Glob pattern: ${options.glob}`);
          } else {
            console.error(`Searched extensions: ${(mergedOptions.extensions ?? DEFAULT_CONFIG_EXTENSIONS).join(', ')}`);
          }
          if (inventory === undefined && !consistencyPolicy && (!layout || options.ast || options.format === 'sarif')) {
            await saveReport([], rules, canonicalDir, undefined, scanResult.errors.length,
              collectConsistency ? directoryConsistency([], canonicalDir, undefined, undefined, groupBy) : undefined);
            process.exit(2);
          }
        }

        // Keep only the files changed relative to the git ref.
        if (!noConfigurationFiles && options.changedOnly !== undefined) {
          let changed: ReturnType<typeof getChangedFiles>;
          try {
            changed = getChangedFiles(
              canonicalDir,
              typeof options.changedOnly === 'string' ? options.changedOnly : undefined
            );
          } catch (err) {
            if (err instanceof ChangedFilesError) {
              console.error(`Error: ${err.message}`);
              process.exit(2);
            }
            throw err;
          }
          if (changed.fellBackToHead) {
            console.error(
              'Note: --changed-only: origin/HEAD does not exist, so only uncommitted and untracked files are scanned; pass a ref (e.g. --changed-only origin/main) to compare with a branch'
            );
          }
          scanResult.files = filterToChanged(scanResult.files, changed.files);
          if (scanResult.files.length === 0) {
            console.error(`No changed configuration files to scan (compared with ${changed.ref}).`);
          }
        }

        if (options.progress) {
          console.error(
            `\nFound ${scanResult.files.length} configuration file(s) to scan.\n`
          );
        }

        const mapping = layout && layoutSummary(layout, canonicalDir, scanResult.files,
          scanResult.layoutExcluded ?? [], grouping, collectConsistency);
        const mappedMembers = mapping && mapping.applied !== 'scan' ? layoutMembersFromMatches(mapping.paths) : undefined;
        const peerMembers = grouping.advisory ? undefined : mappedMembers;

        // AST mode for directory - output ASTs for all files
        if (options.ast) {
          const allAsts: Array<{
            file: string;
            vendor: { id: string; name: string };
            ast: unknown;
          }> = [];

          for (let i = 0; i < scanResult.files.length; i++) {
            const filePath = scanResult.files[i];
            if (!filePath) continue;

            if (options.progress) {
              console.error(
                `[${i + 1}/${scanResult.files.length}] Parsing: ${basename(
                  filePath
                )}`
              );
            }

            try {
              const content = await readFile(filePath, 'utf-8');

              // Resolve vendor per file
              let vendor: VendorSchema | null;
              if (options.vendor === 'auto') {
                const detected = autoDetectVendor(content, filePath, !!options.quiet, !!options.explainVendor);
                vendor = detected.vendor;
              } else {
                vendor = getVendor(options.vendor);
              }
              if (!vendor) {
                allAsts.push({
                  file: filePath,
                  vendor: { id: 'unknown', name: 'Unknown' },
                  ast: null,
                });
                continue;
              }

              const parser = new SchemaAwareParser({ vendor });
              const nodes = parser.parse(content);
              for (const warning of formatParseWarnings(parser.getWarnings(), filePath)) {
                console.error(warning);
              }

              allAsts.push({
                file: filePath,
                vendor: { id: vendor.id, name: vendor.name },
                ast: nodes,
              });
            } catch (err) {
              const errMsg =
                err instanceof Error ? err.message : 'Unknown error';
              console.error(`  Error parsing ${basename(filePath)}: ${errMsg}`);
              allAsts.push({
                file: filePath,
                vendor: { id: 'unknown', name: 'Unknown' },
                ast: null,
              });
            }
          }

          // Output combined AST results
          const output = {
            summary: {
              filesParsed: allAsts.length,
            },
            layout: mapping,
            files: allAsts,
          };
          await stdout().writeJson(output);

          if (options.progress) {
            console.error(`\nParsing complete: ${allAsts.length} files`);
          }
          await exitIfVendorUndetected();
          return;
        }

        // Process each file and collect results
        const totals = await scanFiles(scanResult.files, fileScanContext('directory'));
        const allFileResults = totals.fileResults;
        const scannedInventory = inventory === undefined
          ? undefined
          : reconcileScannedInventory(inventory, canonicalDir, allFileResults, scanResult, inventoryFreshness);
        // Policy paths resolve through the same canonical capture aliases as an external inventory.
        const hierarchyPaths = !scannedInventory && consistencyPolicy?.version === 3
          ? new Map([...reconcileScannedInventory(
              consistencyPolicy.members.map(({ path }) => ({ deviceId: path, path, required: true })),
              canonicalDir, allFileResults, scanResult,
            ).filesByPath].map(([path, file]) => [file.filePath, path]))
          : undefined;
        const inventoryCoverage = scannedInventory?.coverage;
        const hidePeerGroups = reportNeedsConsistency && !consistencyRequested;
        const coverage = inventoryCoverage && (hidePeerGroups || (consistencyRequested && groupBy === undefined))
          ? {
            ...inventoryCoverage,
            devices: inventoryCoverage.devices.map(({ peerGroup, site, role, ...device }) => ({
              ...device,
              ...(!hidePeerGroups && peerGroup !== undefined && { peerGroup }),
              ...(groupBy !== undefined && site !== undefined && { site }),
              ...(groupBy !== undefined && role !== undefined && { role }),
            })),
          }
          : inventoryCoverage;
        const consistency = collectConsistency
          ? directoryConsistency(allFileResults, canonicalDir, scannedInventory, consistencyPolicy, groupBy, hierarchyPaths, peerMembers)
          : undefined;
        const comparisonPaths = grouping.advisory ? undefined : hierarchyPaths;
        const peerGrouping = consistencyRequested
          ? directoryGroupingAdvice(allFileResults, canonicalDir, scannedInventory, consistencyPolicy, comparisonPaths, mappedMembers)
          : undefined;
        // Policy scopes are independent of the optional comparison by mapped folders.
        const advisory = consistencyRequested && consistencyPolicy?.version === 3 && (grouping.advisory || options.format === 'human')
          ? directoryConsistency(allFileResults, canonicalDir, scannedInventory, undefined,
              grouping.advisory ? 'inventory' : 'platform', comparisonPaths, mappedMembers)
          : undefined;
        const evaluatedPolicy = consistencyPolicy && consistency
          ? directoryConsistencyPolicy(consistency, consistencyPolicy, canonicalDir, scanResult.errors, scannedInventory)
          : undefined;
        const policyResult = evaluatedPolicy?.result;
        const policyValidation = evaluatedPolicy?.validation;
        const policyImpact = consistency && policyResult ? buildPolicyImpact(consistency, policyResult) : undefined;
        const partial = allFileResults.some((fr) => fr.partial);
        const filesSkipped = allFileResults.filter((fr) => fr.skipped).length;
        const provenance = provenanceFor(rules);
        const totalFailures = totals.failures;
        const totalPassed = totals.passed;
        const totalSuppressed = totals.suppressed;

        // Output combined results
        if (options.format === 'sarif') {
          const sarifOptions = {
            relativePaths: options.relativePaths,
            baseDir: process.cwd(),
            includePassed: !!options.includePassed,
            provenance,
          };
          await stdout().writeJson(buildMultiFileSarif(allFileResults, rules, sarifOptions));
        } else if (options.format === 'human') {
          // Human-readable output with TTY color detection
          const isColorEnabled = process.stdout.isTTY && !process.env.NO_COLOR;
          const humanFiles = allFileResults.map((fr) => ({
            file: fr.filePath,
            results: fr.results,
            ...(fr.skipped && { skipReason: fr.skipped.reason }),
          }));
          if (!noConfigurationFiles) {
            const findings = formatMultiFileHuman(humanFiles, { color: isColorEnabled, partial });
            await stdout().writeLine(withHumanProvenance(findings, provenance));
          }
          if (mapping) await stdout().writeLine(formatLayoutSummary(mapping));
          if (coverage) {
            const coverageReport = formatInventoryCoverage(coverage);
            await stdout().writeLine(withHumanProvenance(coverageReport, noConfigurationFiles ? provenance : undefined));
          }
          if (consistencyRequested && consistency) {
            if (advisory) {
              await stdout().writeLine(grouping.advisory
                ? 'Peer comparison by repository layout · independent of policy membership'
                : 'Peer comparison by platform · independent of policy membership');
              await stdout().writeLine(formatConsistency(advisory));
            } else await stdout().writeLine(formatConsistency(consistency));
          }
          if (peerGrouping) await stdout().writeLine(formatDirectoryGroupingAdvice(peerGrouping));
          if (policyResult) {
            const summary = policyResult.version === 1
              ? formatConsistencyPolicy(policyResult)
              : formatDirectoryPeerPolicy(policyResult);
            await stdout().writeLine(summary);
          }
          if (policyValidation?.diagnostics.length) await stdout().writeLine(formatPolicyChecks(policyValidation));
          if (policyImpact) {
            const memberCount = policyResult?.version === 3 ? policyResult.members.length : undefined;
            await stdout().writeLine(formatDirectoryPolicyImpact(policyImpact, memberCount));
          }
        } else {
          // Combined JSON output with summary (default)
          const output = {
            ...(consistencyRequested && consistency && { consistency }),
            layout: mapping,
            peerComparison: advisory,
            ...(peerGrouping && { peerGrouping }),
            ...(policyResult && { consistencyPolicy: serializePolicyResult(policyResult) }),
            ...(policyValidation && { policyValidation }),
            ...(policyImpact && { policyImpact }),
            ...(coverage && { coverage }),
            ...(provenance && { provenance }),
            summary: {
              filesScanned: allFileResults.length - filesSkipped,
              ...(filesSkipped > 0 && { filesSkipped }),
              ...(partial && { partial }),
              totalResults: totalFailures + totalPassed,
              failures: totalFailures,
              passed: totalPassed,
              suppressed: totalSuppressed,
            },
            files: allFileResults.map((fr) => ({
              file: fr.filePath,
              vendor: fr.vendor ?? null,
              ...(fr.partial && { partial: true }),
              ...(fr.warnings && { warnings: fr.warnings }),
              ...(fr.skipped && { skipped: true, skipReason: fr.skipped.reason, skipCode: fr.skipped.code }),
              results: enrichResultsWithRuleMetadata(fr.results, rules),
              ...(fr.suppressed && {
                suppressed: suppressedToJson(fr.suppressed, (r) =>
                  enrichResultsWithRuleMetadata(r, rules)
                ),
              }),
              ipSummary: fr.ipSummary,
            })),
          };
          await stdout().writeJson(output);
        }

        // Show summary in progress mode
        if (options.progress && !noConfigurationFiles) {
          console.error(
            `\n${filesSkipped ? 'Incomplete scan' : partial ? 'Partial scan' : 'Scan complete'}: ${allFileResults.length - filesSkipped} files, ${totalFailures} failures, ${totalPassed} passed`
          );
        }

        // Exit with error code if there are failures
        printSuppressionSummary(suppressor);
        await saveReport(allFileResults, rules, canonicalDir, scannedInventory, scanResult.errors.length,
          consistency, policyResult, hierarchyPaths, mapping);
        if (noConfigurationFiles || partial || filesSkipped > 0 || policyResult?.status === 'incomplete') {
          await exitAfterOutput(2);
        }
        if (policyResult?.status === 'mismatch' ||
          allFileResults.some((fr) => shouldFail(fr.results, options.failOn, gateRuleIds))) {
          await exitAfterOutput(1);
        }
        return;
      }

      // File mode - Require at least one file for scanning (FR-014)
      if (files.length === 0) {
        // `-v edge.cfg` makes the file name the vendor and leaves nothing to scan: say so, not just print help.
        if (options.vendor !== 'auto') {
          try {
            getVendor(options.vendor);
          } catch {
            console.error(`Error: Unknown vendor '${options.vendor}'`);
            console.error(`Available vendors: ${getAvailableVendors().join(', ')}, auto`);
            console.error(VENDOR_HINT);
            process.exit(2);
          }
        }
        program.help();
        return;
      }

      // FR-020: Validate stdin argument usage
      const stdinValidation = validateStdinArgument(files, !!options.directory);
      if (!stdinValidation.valid) {
        console.error(`Error: ${stdinValidation.error}`);
        process.exit(2);
      }

      // FR-017: Stdin mode - read configuration from stdin
      if (isStdinRequested(files)) {
        const stdinResult = await readStdin();

        if (!stdinResult.success) {
          console.error(`Error: ${stdinResult.error}`);
          process.exit(2);
        }

        const content = stdinResult.content!;

        // Resolve vendor (FR-018: auto-detect unless --vendor specified)
        let vendor: VendorSchema;
        if (options.vendor === 'auto') {
          const detected = autoDetectVendor(content, '<stdin>', !!options.quiet, !!options.explainVendor);
          if (!detected.vendor) return reportUndetectedScan('<stdin>', detected.reason);
          vendor = detected.vendor;
          if (!options.quiet && !options.ast) {
            console.error(`Detected vendor: ${vendor.name} (${vendor.id})`);
          }
        } else {
          try {
            vendor = getVendor(options.vendor);
          } catch {
            console.error(`Error: Unknown vendor '${options.vendor}'`);
            console.error(`Available vendors: ${getAvailableVendors().join(', ')}, auto`);
            console.error(VENDOR_HINT);
            process.exit(2);
          }
        }

        // A gated scan uses the exact rule set its gate was validated against.
        const stdinRules = gateRuleIds.size ? rules : await resolveRules({
          configPath: options.config,
          noConfig: options.config === false,
          rulesPath: options.rules,
          packPaths: options.pack,
          packLoaders: pluginPackLoaders,
          pluginOptions: options,
          strictPacks: options.strictPacks,
          jsonRulesPaths: options.jsonRules,
          disableIds: options.disable ?? [],
          vendorId: vendor.id,
          cwd: workingDir,
          allowedBaseDirs,
        });

        if (options.ast) {
          const parser = new SchemaAwareParser({ vendor });
          const nodes = parser.parse(content);
          for (const warning of formatParseWarnings(parser.getWarnings(), '<stdin>')) {
            console.error(warning);
          }
          const output = {
            vendor: { id: vendor.id, name: vendor.name },
            ast: nodes,
          };
          await stdout().writeJson(output);
          return;
        }

        const { results: stdinKept, suppressed: stdinSuppressed, document: stdinDocument, warnings, skippedScan } = scanText(
          content,
          vendor,
          new RuleSet(stdinRules),
          suppressor
        );
        if (skippedScan) return reportSkippedScan('<stdin>', vendor, skippedScan, stdinRules);
        const partial = partialScanInfo(warnings);
        const provenance = provenanceFor(stdinRules);
        let results = stdinKept;

        if (options.quiet) {
          results = results.filter((r) => !r.passed);
        }

        // Extract IP summary from stdin content (include subnet network addresses)
        let stdinIpSummary;
        try {
          stdinIpSummary = extractIPSummary(content, { includeSubnetNetworks: true });

          // Apply IP filtering if enabled (via CLI option or config)
          if (filterSpecialIps) {
            stdinIpSummary = filterIPSummary(stdinIpSummary, {
              keepPublic: true,
              keepPrivate: true,
              keepCgnat: true,
              keepLoopback: false,
              keepLinkLocal: false,
              keepMulticast: false,
              keepReserved: false,
              keepUnspecified: false,
              keepBroadcast: false,
              keepDocumentation: false,
            });
          }
        } catch (error) {
          if (error instanceof InputValidationError) {
            console.error(`Input validation error: ${error.message}`);
            process.exit(2);
          }
          throw error;
        }

        // FR-021: Use <stdin> as filename in output
        if (options.format === 'sarif') {
          const sarifOptions = {
            relativePaths: options.relativePaths,
            baseDir: process.cwd(),
            includePassed: !!options.includePassed,
            maskedLines: maskedLinesOf(stdinDocument, results, stdinSuppressed, !!options.includePassed),
            suppressed: stdinSuppressed,
            warnings: partial?.warnings,
            provenance,
          };
          await stdout().writeJson(buildSarif(results, '<stdin>', stdinRules, sarifOptions, stdinIpSummary));
        } else if (options.format === 'human') {
          // Human-readable output with TTY color detection
          const isColorEnabled = process.stdout.isTTY && !process.env.NO_COLOR;
          await stdout().writeLine(withHumanProvenance(formatHuman(results, '<stdin>', { color: isColorEnabled, partial: !!partial }), provenance));
        } else {
          // JSON output (default)
          const output = {
            file: '<stdin>',
            vendor: { id: vendor.id, name: vendor.name },
            ...partial,
            ...(provenance && { provenance }),
            results: enrichResultsWithRuleMetadata(results, stdinRules),
            suppressed: suppressedToJson(stdinSuppressed, (r) =>
              enrichResultsWithRuleMetadata(r, stdinRules)
            ),
            ipSummary: stdinIpSummary,
          };
          await stdout().writeJson(output);
        }

        printSuppressionSummary(suppressor);
        if (assessmentRequest) {
          await saveReport([{
            filePath: '<stdin>', results: stdinKept, suppressed: stdinSuppressed, vendor, ...partial,
          }], stdinRules);
        }
        if (partial) await exitAfterOutput(2);
        if (shouldFail(results, options.failOn, gateRuleIds)) {
          await exitAfterOutput(1);
        }
        return;
      }

      // FR-014/FR-015: Multi-file mode - process all files and aggregate results
      if (files.length > 1) {
        const totals = await scanFiles(files, fileScanContext('files'));
        const allFileResults = totals.fileResults;
        const partial = allFileResults.some((fr) => fr.partial);
        const filesSkipped = allFileResults.filter((fr) => fr.skipped).length;
        const provenance = provenanceFor(rules);
        const totalFailures = totals.failures;
        const totalPassed = totals.passed;
        const totalSuppressed = totals.suppressed;

        // Output combined results (FR-015)
        if (options.format === 'sarif') {
          const sarifOptions = {
            relativePaths: options.relativePaths,
            baseDir: process.cwd(),
            includePassed: !!options.includePassed,
            provenance,
          };
          await stdout().writeJson(buildMultiFileSarif(allFileResults, rules, sarifOptions));
        } else if (options.format === 'human') {
          // Human-readable output with TTY color detection
          const isColorEnabled = process.stdout.isTTY && !process.env.NO_COLOR;
          const humanFiles = allFileResults.map((fr) => ({
            file: fr.filePath,
            results: fr.results,
            ...(fr.skipped && { skipReason: fr.skipped.reason }),
          }));
          await stdout().writeLine(withHumanProvenance(formatMultiFileHuman(humanFiles, { color: isColorEnabled, partial }), provenance));
        } else {
          // JSON output (default)
          const output = {
            ...(provenance && { provenance }),
            summary: {
              filesScanned: allFileResults.length - filesSkipped,
              ...(filesSkipped > 0 && { filesSkipped }),
              ...(partial && { partial }),
              totalResults: totalFailures + totalPassed,
              failures: totalFailures,
              passed: totalPassed,
              suppressed: totalSuppressed,
            },
            files: allFileResults.map((fr) => ({
              file: fr.filePath,
              vendor: fr.vendor ?? null,
              ...(fr.partial && { partial: true }),
              ...(fr.warnings && { warnings: fr.warnings }),
              ...(fr.skipped && { skipped: true, skipReason: fr.skipped.reason, skipCode: fr.skipped.code }),
              results: enrichResultsWithRuleMetadata(fr.results, rules),
              ...(fr.suppressed && {
                suppressed: suppressedToJson(fr.suppressed, (r) =>
                  enrichResultsWithRuleMetadata(r, rules)
                ),
              }),
              ipSummary: fr.ipSummary,
            })),
          };
          await stdout().writeJson(output);
        }

        printSuppressionSummary(suppressor);
        await saveReport(allFileResults, rules);
        if (partial || filesSkipped > 0) await exitAfterOutput(2);
        if (allFileResults.some((fr) => shouldFail(fr.results, options.failOn, gateRuleIds))) {
          await exitAfterOutput(1);
        }
        return;
      }

      // Single file mode
      const file = files[0]!;

      // Validate file path (security: path traversal, symlink resolution, boundary check)
      const fileValidation = validateInputFilePath(
        file,
        MAX_CONFIG_SIZE,
        allowedBaseDirs
      );
      if (!fileValidation.valid) {
        if (fileValidation.error?.includes('outside allowed directories')) {
          console.error(`Error: File is outside project directory: ${file}`);
          console.error(`Hint: Use --allow-external to bypass this check`);
        } else {
          console.error(`Error: ${fileValidation.error}`);
        }
        process.exit(2);
      }

      const filePath = fileValidation.canonicalPath!;

      // Additional file size check (L-2 fix)
      const stats = statSync(filePath);
      if (stats.size > MAX_CONFIG_SIZE) {
        console.error(
          `Error: File exceeds maximum size (${
            MAX_CONFIG_SIZE / 1024 / 1024
          }MB)`
        );
        process.exit(2);
      }

      const content = await readFile(filePath, 'utf-8');

      // Resolve vendor BEFORE rule resolution (so vendor filter is applied)
      let vendor: VendorSchema;
      if (options.vendor === 'auto') {
        const detected = autoDetectVendor(content, file, !!options.quiet, !!options.explainVendor);
        if (!detected.vendor) return reportUndetectedScan(filePath, detected.reason);
        vendor = detected.vendor;
        // Show detected vendor in non-quiet mode
        if (!options.quiet && !options.ast) {
          console.error(`Detected vendor: ${vendor.name} (${vendor.id})`);
        }
      } else {
        try {
          vendor = getVendor(options.vendor);
        } catch {
          console.error(`Error: Unknown vendor '${options.vendor}'`);
          console.error(
            `Available vendors: ${getAvailableVendors().join(', ')}, auto`
          );
          console.error(VENDOR_HINT);
          process.exit(2);
        }
      }

      // A gated scan uses the exact rule set its gate was validated against.
      const singleFileRules = gateRuleIds.size ? rules : await resolveRules({
        configPath: options.config,
        noConfig: options.config === false,
        rulesPath: options.rules,
        packPaths: options.pack,
        packLoaders: pluginPackLoaders,
        pluginOptions: options,
        strictPacks: options.strictPacks,
        jsonRulesPaths: options.jsonRules,
        disableIds: options.disable ?? [],
        vendorId: vendor.id, // Now we have the actual detected vendor
        cwd: configSearchDir,
        allowedBaseDirs,
      });

      if (options.ast) {
        const parser = new SchemaAwareParser({ vendor });
        const nodes = parser.parse(content);
        for (const warning of formatParseWarnings(parser.getWarnings(), filePath)) {
          console.error(warning);
        }
        // Include vendor info in AST output
        const output = {
          vendor: {
            id: vendor.id,
            name: vendor.name,
          },
          ast: nodes,
        };
        await stdout().writeJson(output);
        return;
      }

      const { results: kept, suppressed, document, warnings, skippedScan } = scanText(
        content,
        vendor,
        new RuleSet(singleFileRules),
        suppressor,
        filePath
      );
      if (skippedScan) return reportSkippedScan(filePath, vendor, skippedScan, singleFileRules);
      const partial = partialScanInfo(warnings);
      const provenance = provenanceFor(singleFileRules);
      let results = kept;

      // Filter to failures only if quiet mode
      if (options.quiet) {
        results = results.filter((r) => !r.passed);
      }

      // Extract IP summary from content (include subnet network addresses)
      let ipSummary = extractIPSummary(content, { includeSubnetNetworks: true });

      // Apply IP filtering if enabled (via CLI option or config)
      if (filterSpecialIps) {
        ipSummary = filterIPSummary(ipSummary, {
          keepPublic: true,
          keepPrivate: true,
          keepCgnat: true,
          keepLoopback: false,
          keepLinkLocal: false,
          keepMulticast: false,
          keepReserved: false,
          keepUnspecified: false,
          keepBroadcast: false,
          keepDocumentation: false,
        });
      }

      // Output results based on format
      if (options.format === 'sarif') {
        const sarifOptions = {
          relativePaths: options.relativePaths,
          baseDir: process.cwd(),
          includePassed: !!options.includePassed,
          maskedLines: maskedLinesOf(document, results, suppressed, !!options.includePassed),
          warnings: partial?.warnings,
          suppressed,
          provenance,
        };
        await stdout().writeJson(
          buildSarif(results, filePath, singleFileRules, sarifOptions, ipSummary)
        );
      } else if (options.format === 'human') {
        // Human-readable output with TTY color detection
        const isColorEnabled = process.stdout.isTTY && !process.env.NO_COLOR;
        await stdout().writeLine(withHumanProvenance(formatHuman(results, filePath, { color: isColorEnabled, partial: !!partial }), provenance));
      } else {
        // Include vendor info and IP summary in JSON output (default)
        const output = {
          vendor: {
            id: vendor.id,
            name: vendor.name,
          },
          ...partial,
          ...(provenance && { provenance }),
          results: enrichResultsWithRuleMetadata(results, singleFileRules),
          suppressed: suppressedToJson(suppressed, (r) =>
            enrichResultsWithRuleMetadata(r, singleFileRules)
          ),
          ipSummary,
        };
        await stdout().writeJson(output);
      }

      // Exit with error code if there are failures
      printSuppressionSummary(suppressor);
      if (assessmentRequest) {
        await saveReport([{ filePath, results: kept, suppressed, vendor, ...partial }], singleFileRules);
      }
      if (partial) await exitAfterOutput(2);
      if (shouldFail(results, options.failOn, gateRuleIds)) {
        await exitAfterOutput(1);
      }
    } catch (error) {
      // Structured error handling (L-1 fix)
      if (error instanceof SentriflowError) {
        console.error(`Error: ${error.toUserMessage()}`);
      } else if (error instanceof ConsistencyPolicyError) {
        console.error(`Error: ${validationArgument !== undefined ? '--validate-policy' : '--consistency-policy'}: ${error.message}`);
      } else if (error instanceof InventoryError || error instanceof AssessmentReportError) {
        console.error(`Error: ${error.message}`);
      } else if (error instanceof InputValidationError) {
        // T013/T014: Handle size limit and format validation errors
        console.error(`Input validation error: ${error.message}`);
      } else {
        console.error('Error: An unexpected error occurred');
      }
      // Part of a report may already be on stdout.
      await exitAfterOutput(2);
    }
  });

/**
 * Plugin hook.
 *
 * Plugins named in SENTRIFLOW_PLUGINS add commands, options and pack loaders
 * before the command line is parsed. No plugin is loaded by default. The
 * plugin contract is documented in src/plugins.ts.
 */
if (!isMainThread && parentPort && isScanWorkerInit(workerData)) {
  // this module was started as a --jobs scan worker (src/parallel/pool.ts)
  void runScanWorker(workerData, parentPort);
} else {
  registerSanitizeCommand(program);
  registerVersionCommand(program, () => ({
    cli: cliVersion,
    core: coreVersion,
    builtInRules: builtInRuleIds.size,
    ...runtimeVersions(),
  }));
  const args = process.argv.slice(2);
  try {
    validationArgument = readValidationArgument(args);
  } catch (error) {
    console.error(error instanceof InventoryError ? 'Error: ' + error.message : 'Error: Invalid --validate-policy argument');
    process.exit(2);
  }
  loadPlugins(program, {
    cliVersion,
    requestedModules: validationArgument !== undefined ? [] : pluginRequests,
  })
    .then((loaders) => {
      pluginPackLoaders = loaders;
    })
    .then(async () => {
      reportArguments = readReportArguments(args);
      consistencyPolicyArgument = readConsistencyPolicyArgument(args);
      peerGroupArgument = readPeerGroupArgument(args);
      layoutArgument = readLayoutArgument(args);
      if (layoutArgument === undefined && !reportArguments && validationArgument === undefined && consistencyPolicyArgument === undefined && peerGroupArgument === undefined) {
        program.parse();
        return;
      }
      // Even a successful early exit (help or version, including clustered flags)
      // would skip validation. Successful checks exit from the action above.
      program.exitOverride(error => {
        if (validationArgument !== undefined && error.exitCode === 0) {
          console.error('Error: Use --validate-policy separately from help or version options.');
          process.exit(2);
        }
        process.exit(error.exitCode === 0 ? 0 : 2);
      });
      program.hook('preSubcommand', () => {
        if (validationArgument !== undefined) {
          throw new InventoryError('--validate-policy cannot be used with a subcommand');
        }
        if (reportArguments) {
          throw new AssessmentReportError('--report requires a rule scan and cannot be used with a subcommand');
        }
        if (layoutArgument !== undefined) {
          throw new InventoryError('--layout and --no-layout require a directory scan (-D)');
        }
        if (peerGroupArgument !== undefined) {
          throw new InventoryError('--peer-group-by requires a directory scan (-D) with human or JSON output');
        }
        if (consistencyPolicyArgument !== undefined) {
          throw new ConsistencyPolicyError('Requires a directory scan (-D) with human or JSON output');
        }
      });
      await program.parseAsync();
    })
    .catch((error: unknown) => {
      // A requested plugin that is broken must not be skipped: the run would
      // proceed without the pack formats or checks it provides.
      const message = error instanceof Error ? error.message : String(error);
      console.error(error instanceof ConsistencyPolicyError ? `Error: --consistency-policy: ${message}`
        : error instanceof AssessmentReportError || error instanceof InventoryError ? `Error: ${message}` : message);
      process.exit(2);
    });
}
