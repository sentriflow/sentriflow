import { constants } from 'node:fs';
import { copyFile, link, lstat, mkdir, mkdtemp, realpath, rm, unlink, writeFile } from 'node:fs/promises';
import { basename, isAbsolute, join, relative, resolve, sep, win32 } from 'node:path';
import { RuleSet, type IRule } from '@sentriflow/core';
import { allRules } from '@sentriflow/rules-default';
import { isFailedEvaluation } from '../../reports/src/evaluation';
import { renderHtml } from '../../reports/src/html';
import {
  buildAssessment, ReportInputError, type Assessment, type Audience, type InputFile, type ReportInput,
} from '../../reports/src/model';
import { renderXlsx } from '../../reports/src/xlsx';
import { redactPaths } from './errorText';
import { ruleSelectionIdentity } from './provenance';
import type { FileResults } from './sarif';
import { hasInvalidPassedValue } from './scanFile';
import { inventoryScanState, worstOutcomes, type ScannedInventory } from './scanInventory';

export class AssessmentReportError extends Error {
  override name = 'AssessmentReportError';
}

const reportOptions = {
  '--report': 'report',
  '--report-format': 'reportFormat',
  '--report-audience': 'reportAudience',
  '--report-title': 'reportTitle',
} as const;
type ReportOption = keyof typeof reportOptions;
type ReportArguments = Partial<Record<(typeof reportOptions)[ReportOption], string>>;
type ReportFormat = 'html' | 'xlsx';

interface ReportRequest {
  directory: string;
  formats: ReportFormat[];
  audience: Audience;
  title?: string;
}

/** Match tokens before Commander can consume a report flag as another option's value. */
export function readReportArguments(args: readonly string[]): ReportArguments | undefined {
  const reportArgs: ReportArguments = {};
  for (const [index, arg] of args.entries()) {
    if (arg === '--') break;
    const equals = arg.indexOf('=');
    const option = equals < 0 ? arg : arg.slice(0, equals);
    if (!Object.hasOwn(reportOptions, option)) continue;
    const key = reportOptions[option as ReportOption];
    if (reportArgs[key] !== undefined) throw new AssessmentReportError(`${option} can only be given once`);
    const value = equals < 0 ? args[index + 1] : arg.slice(equals + 1);
    if (!value?.trim() || (equals < 0 && value.startsWith('-'))) {
      throw new AssessmentReportError(`${option} requires a value`);
    }
    reportArgs[key] = value;
  }
  return Object.keys(reportArgs).length ? reportArgs : undefined;
}

export function resolveReportRequest(
  args: ReportArguments | undefined,
  parsed: ReportArguments,
): ReportRequest | undefined {
  for (const [flag, key] of Object.entries(reportOptions)) {
    if (args?.[key] !== parsed[key]) throw new AssessmentReportError(`${flag} must be given as a standalone option`);
  }
  if (!args) return undefined;
  if (!args.report) throw new AssessmentReportError('Report options require --report <directory>');
  if (/^[\\/]{2}/.test(args.report)) {
    throw new AssessmentReportError('--report requires a local directory and rejects UNC paths');
  }

  const formats: ReportFormat[] = [];
  for (const format of (args.reportFormat ?? 'html').split(',')) {
    if ((format !== 'html' && format !== 'xlsx') || formats.includes(format)) {
      throw new AssessmentReportError('--report-format must be html, xlsx, or html,xlsx');
    }
    formats.push(format);
  }
  const audience = args.reportAudience ?? 'internal';
  if (audience !== 'internal' && audience !== 'executive' && audience !== 'anonymised') {
    throw new AssessmentReportError('--report-audience must be internal, executive, or anonymised');
  }
  return {
    directory: args.report, formats, audience,
    title: audience === 'internal' ? args.reportTitle : undefined,
  };
}

interface ReportScan {
  files: readonly FileResults[];
  root: string;
  rules: readonly IRule[];
  beganAt: number;
  version: string;
  inventory?: ScannedInventory;
  maxAgeHours?: number;
  discoveryWarnings?: number;
}

const builtIns = new Set(allRules);

// The CLI's general diagnostic helper retains single-component paths like /etc.
// Report text omits these and root-level file URLs too.
const ROOT_PATH = /(?<![^\s'"\x60(<>[\]{},;=])(?:file:\/\/|[A-Za-z]:)?[\\/]+[^\s'"\x60()<>[\]{},;=]*/g;

function reportText(text: string): string {
  return redactPaths(text).replace(ROOT_PATH, '[path]');
}

function reportPath(root: string, path: string): string {
  const relativePath = relative(root, resolve(root, path));
  if (relativePath === '..' || relativePath.startsWith('..' + sep) ||
      isAbsolute(relativePath) || win32.isAbsolute(relativePath)) {
    return win32.basename(path);
  }
  return relativePath.split(sep).join('/');
}

function toInputFile(file: FileResults, source: Pick<InputFile, 'name' | 'path' | 'state'>, rules: RuleSet): InputFile {
  const results: InputFile['results'][number][] = [];
  let evaluationFailed = false;
  for (const result of file.results) {
    if (isFailedEvaluation(result)) {
      evaluationFailed = true;
    } else if (!result.passed) {
      const { ruleId, level, loc, absent, message, remediation } = result;
      results.push({
        passed: false, ruleId, level, loc, absent,
        message: reportText(message),
        remediation: remediation === undefined ? undefined : reportText(remediation),
      });
    }
  }
  let suppressed = 0;
  for (const { result } of file.suppressed ?? []) {
    if (isFailedEvaluation(result)) evaluationFailed = true;
    else suppressed++;
  }
  const vendor = file.vendor?.id;
  const noRules = vendor !== undefined && rules.forVendor(vendor).length === 0;
  const state = source.state === 'scanned' && (evaluationFailed || noRules) ? 'partial' : source.state;
  return { ...source, vendor, state, results, suppressed };
}

/** Scan output counts a capture without statements as an error; the report has its own state for it. */
function reportState(file: FileResults | undefined, state: InputFile['state']): InputFile['state'] {
  return state === 'error' && file?.skipped?.code === 'NO_STATEMENTS' ? 'noStatements' : state;
}

function inventoryFiles(inventory: ScannedInventory, root: string, rules: RuleSet): InputFile[] {
  const observed = (path: string, scanState: InputFile['state'], deviceId?: string): InputFile => {
    const file = inventory.filesByPath.get(path);
    const label = reportPath(root, path);
    const state = reportState(file, scanState);
    const source = { name: deviceId === undefined ? label : reportText(deviceId), path: label, state };
    return file ? toInputFile(file, source, rules) : { ...source, results: [] };
  };
  return [
    ...inventory.coverage.devices.map(({ deviceId, path, state, required, freshness, capturedAt }): InputFile => ({
      ...observed(path, state, deviceId),
      scope: required ? 'required' : 'optional',
      freshness,
      capturedAt,
    })),
    ...inventory.coverage.unexpected.map(({ path, state }): InputFile => ({
      ...observed(path, state),
      scope: 'unexpected',
    })),
  ];
}

function scanFileInput(file: FileResults, root: string, rules: RuleSet): InputFile {
  const { filePath } = file;
  const path = filePath === '<stdin>' ? undefined : reportPath(root, filePath);
  return toInputFile(file, {
    name: path === undefined ? 'Standard input' : path || 'Configuration',
    path,
    state: reportState(file, inventoryScanState(file)),
  }, rules);
}

function uniqueFileNames(files: readonly InputFile[]): InputFile[] {
  const used = new Set(files.map(({ name }) => name));
  const counts = new Map<string, number>();
  return files.map((file) => {
    const prev = counts.get(file.name);
    if (prev === undefined) {
      counts.set(file.name, 1);
      return file;
    }
    let count = prev + 1;
    let name = `${file.name} (${count})`;
    while (used.has(name)) name = `${file.name} (${++count})`;
    counts.set(file.name, count);
    used.add(name);
    return { ...file, name };
  });
}

/** Reports evidence the model rejects, such as a custom rule's unknown severity, as its own error. */
function validAssessment(input: ReportInput): Assessment {
  try {
    return buildAssessment(input);
  } catch (error) {
    if (error instanceof ReportInputError) {
      throw new AssessmentReportError(`Cannot build the assessment report. ${error.message}`);
    }
    throw error;
  }
}

function assessmentForScan(request: ReportRequest, scan: ReportScan): Assessment {
  if (scan.files.some((file) => file.invalidPassedValue ?? hasInvalidPassedValue(file.results, file.suppressed))) {
    throw new AssessmentReportError('The scan returned a rule result with an invalid passed value');
  }
  const rules = new RuleSet(scan.rules);
  // Scanned paths are canonical, so a file named twice or reached through a symlink counts once.
  const outcomes = worstOutcomes(scan.files, ({ filePath }) => filePath === '<stdin>' ? filePath : resolve(scan.root, filePath));
  const files = scan.inventory
    ? inventoryFiles(scan.inventory, scan.root, rules)
    : [...outcomes.values()].map(({ file }) => scanFileInput(file, scan.root, rules));
  const byId = new Map(scan.rules.map((rule) => [rule.id, rule]));
  const selection = ruleSelectionIdentity(scan.rules);
  return validAssessment({
    files: uniqueFileNames(files),
    audience: request.audience,
    title: request.title === undefined ? undefined : reportText(request.title),
    generatedAt: new Date(scan.beganAt).toISOString(),
    version: scan.version,
    inventory: scan.inventory !== undefined,
    maxAgeHours: scan.maxAgeHours,
    ruleCount: selection.count,
    ruleHash: selection.sha256,
    trustedRuleIds: new Set(scan.rules.filter((rule) => builtIns.has(rule)).map(({ id }) => id)),
    discoveryWarnings: scan.discoveryWarnings,
    guidance: (id) => {
      const metadata = byId.get(id)?.metadata;
      return metadata && {
        title: metadata.description === undefined ? undefined : reportText(metadata.description),
        remediation: metadata.remediation === undefined ? undefined : reportText(metadata.remediation),
      };
    },
  });
}

// FAT, exFAT, SMB and some FUSE filesystems reject hard links with one of these codes.
const NO_HARD_LINKS = new Set<unknown>(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'EXDEV', 'ENOSYS']);

function errorCode(error: unknown): unknown {
  return error instanceof Error && 'code' in error ? error.code : undefined;
}

/** Publishes a staged file without replacing anything and returns the identity of the published file. */
async function publish(staged: string, destination: string): Promise<{ dev: number; ino: number }> {
  let published = staged;
  try {
    // Linking within the output directory publishes the complete file exclusively,
    // including when the destination is an existing or dangling symlink.
    await link(staged, destination);
  } catch (error) {
    if (!NO_HARD_LINKS.has(errorCode(error))) throw error;
    // An exclusive copy refuses the same destinations, keeps the staged 0600 mode
    // and removes its own partial file if the copy fails.
    await copyFile(staged, destination, constants.COPYFILE_EXCL);
    published = destination;
  }
  const { dev, ino } = await lstat(published);
  return { dev, ino };
}

export async function saveAssessmentReport(request: ReportRequest, scan: ReportScan): Promise<void> {
  try {
    const assessment = assessmentForScan(request, scan);
    await mkdir(request.directory, { recursive: true });
    const directory = await realpath(request.directory);
    const staged = await mkdtemp(join(directory, '.assessment-'));
    const published: { name: string; dev: number; ino: number }[] = [];
    try {
      for (const format of request.formats) {
        const contents = format === 'html' ? renderHtml(assessment) : renderXlsx(assessment);
        await writeFile(join(staged, `assessment.${format}`), contents, { mode: 0o600 });
      }
      for (const format of request.formats) {
        const name = `assessment.${format}`;
        try {
          published.push({ name, ...await publish(join(staged, name), join(directory, name)) });
        } catch (error) {
          if (errorCode(error) === 'EEXIST') {
            throw new AssessmentReportError(`${name} already exists in the report directory`);
          }
          throw error;
        }
      }
    } catch (error) {
      for (const { name, dev, ino } of published) {
        const destination = join(directory, name);
        const current = await lstat(destination, { throwIfNoEntry: false });
        if (current?.ino === ino && current.dev === dev) await unlink(destination);
      }
      throw error;
    } finally {
      try {
        // Antivirus and indexing software on Windows can briefly hold a new file open.
        await rm(staged, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      } catch {
        // Leftover staging must not turn a published report, or an earlier error, into a write failure.
        console.error(`Warning: Could not remove the temporary folder ${basename(staged)} from the report directory`);
      }
    }
  } catch (error) {
    if (error instanceof AssessmentReportError) throw error;
    throw new AssessmentReportError('Could not write the assessment report to the requested directory');
  }
}
