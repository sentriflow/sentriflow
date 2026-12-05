/**
 * Scan feedback
 *
 * What the user sees after a scan: a notification and whether the Problems
 * view opens. Only scans the user starts (the scan commands) get feedback;
 * scans that run as a file is opened, edited or saved stay silent.
 *
 * Pure: no `vscode` import, so the decisions are tested with `bun test`.
 */

/** Who started the scan: a scan command, or an open, edit or save event. */
export type ScanTrigger = 'explicit' | 'automatic';

/** What a scan of one document did. */
export type ScanOutcome =
  | { readonly kind: 'scanned'; readonly findings: number }
  | { readonly kind: 'undetected'; readonly reason: string }
  | { readonly kind: 'empty' }
  /** Not a saved file (untitled and other schemes): never scanned. */
  | { readonly kind: 'unsaved' }
  /** The language is not one SentriFlow scans on its own; scan commands always scan. */
  | { readonly kind: 'skipped' }
  /** A newer scan of the same document replaced this one. */
  | { readonly kind: 'superseded' }
  | { readonly kind: 'failed' };

/** A button on the notification. */
export type FeedbackAction = 'Show' | 'Select Vendor' | 'Show Log';

export interface ScanFeedback {
  readonly message?: {
    readonly level: 'info' | 'warning';
    readonly text: string;
    readonly actions: readonly FeedbackAction[];
  };
  /** Open the Problems view now. */
  readonly revealProblems: boolean;
}

/** Shown when a scan, vendor or language command finds no editor to act on. */
export const NO_EDITOR_TEXT = 'SentriFlow: Open a configuration file first.';

const plural = (count: number, word: string): string => `${count} ${word}${count === 1 ? '' : 's'}`;

/** `SentriFlow: 3 findings in edge.cfg`, or `SentriFlow: No findings in edge.cfg`. */
export function findingsText(findings: number, target: string): string {
  return findings === 0
    ? `SentriFlow: No findings in ${target}`
    : `SentriFlow: ${plural(findings, 'finding')} in ${target}`;
}

const SILENT: ScanFeedback = { revealProblems: false };

/**
 * The feedback for a scan of one document (or a selection, `target` naming it).
 * `autoReveal` is the `sentriflow.revealResultsOnScan` setting.
 */
export function scanFeedback(
  trigger: ScanTrigger,
  outcome: ScanOutcome,
  target: string,
  autoReveal: boolean,
): ScanFeedback {
  if (trigger === 'automatic') return SILENT;
  switch (outcome.kind) {
    case 'scanned':
      return outcome.findings > 0
        ? {
            message: { level: 'info', text: findingsText(outcome.findings, target), actions: ['Show'] },
            revealProblems: autoReveal,
          }
        : { message: { level: 'info', text: findingsText(0, target), actions: [] }, revealProblems: false };
    case 'undetected':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: Couldn't detect the vendor of ${target} (${outcome.reason}). Choose one to scan it.`,
          actions: ['Select Vendor'],
        },
        revealProblems: false,
      };
    case 'empty':
      return {
        message: { level: 'info', text: `SentriFlow: ${target} is empty. Nothing to scan.`, actions: [] },
        revealProblems: false,
      };
    case 'unsaved':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: Save ${target} as a file (for example .cfg) to scan it.`,
          actions: [],
        },
        revealProblems: false,
      };
    case 'skipped':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: ${target} was not scanned because of its language. Run "SentriFlow: Set as Network Config" and scan again.`,
          actions: [],
        },
        revealProblems: false,
      };
    case 'superseded':
      return SILENT;
    case 'failed':
      return {
        message: {
          level: 'warning',
          text: `SentriFlow: The scan of ${target} failed. Turn on "SentriFlow: Toggle Debug Logging" and scan again to see why.`,
          actions: ['Show Log'],
        },
        revealProblems: false,
      };
  }
}

/**
 * The feedback for an Explorer scan of files and folders: `findings` across
 * `files` scanned, `failedFiles` of which could not be read or scanned.
 */
export function bulkScanFeedback(
  files: number,
  findings: number,
  failedFiles: number,
  autoReveal: boolean,
): ScanFeedback {
  const where = plural(files, 'file');
  let text = findings === 0 ? `SentriFlow: No findings in ${where}` : `SentriFlow: ${plural(findings, 'finding')} in ${where}`;
  const actions: FeedbackAction[] = [];
  if (findings > 0) actions.push('Show');
  if (failedFiles > 0) {
    text += ` (${plural(failedFiles, 'file')} could not be scanned)`;
    actions.push('Show Log');
  }
  return {
    message: { level: failedFiles > 0 ? 'warning' : 'info', text, actions },
    revealProblems: autoReveal && findings > 0,
  };
}
