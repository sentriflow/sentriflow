import { lstat, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  ConsistencyPolicyError, MAX_REPOSITORY_LAYOUT_BYTES, REPOSITORY_LAYOUT_FILE, mapLayoutPath,
  parseRepositoryLayoutJson, type GroupingMethod, type RepositoryLayout,
} from '@sentriflow/core';
import { directoryCaptureId, readUniqueOption, type PolicyDocument } from './consistency';
import { redactPaths } from './errorText';
import { InventoryError } from './scanInventory';
import { validateInputFilePath } from './security/pathValidator';

export interface ScanLayout {
  definition: RepositoryLayout;
  file: string;
  automatic: boolean;
}

/** Reject conflicting flags before the option parser can silently choose the last one. */
export function readLayoutArgument(args: readonly string[]): string | false | undefined {
  const file = readUniqueOption(args, '--layout', duplicate =>
    new InventoryError(duplicate ? 'Provide --layout only once' : 'Provide a file path for --layout'));
  const end = args.indexOf('--');
  if (!(end === -1 ? args : args.slice(0, end)).includes('--no-layout')) return file;
  if (file) throw new InventoryError('Choose either --layout or --no-layout');
  return false;
}

/** The only file discovered in a capture tree is a bounded, data-only JSON document at its root. */
export async function loadScanLayout(
  root: string, option: string | false | undefined, noConfig: boolean, allowedBaseDirs?: string[],
): Promise<ScanLayout | undefined> {
  if (option === false || (option === undefined && noConfig)) return;
  const automatic = option === undefined;
  const file = option ?? join(root, REPOSITORY_LAYOUT_FILE);
  if (automatic) {
    let entry;
    try { entry = await lstat(file); }
    catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw new InventoryError('Cannot inspect ' + REPOSITORY_LAYOUT_FILE);
    }
    if (!entry.isFile()) throw new InventoryError(REPOSITORY_LAYOUT_FILE + ' must be a regular file, not a symlink');
  }
  const input = validateInputFilePath(file, MAX_REPOSITORY_LAYOUT_BYTES, automatic ? [root] : allowedBaseDirs);
  if (!input.valid || !input.canonicalPath) {
    throw new InventoryError('--layout: ' + redactPaths(input.error ?? 'Invalid repository layout path'));
  }
  try {
    const bytes = await readFile(input.canonicalPath);
    const definition = parseRepositoryLayoutJson(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    return { definition, file: input.canonicalPath, automatic };
  } catch (error) {
    throw new InventoryError('--layout: ' + (error instanceof ConsistencyPolicyError
      ? error.message : 'Cannot read repository layout as UTF-8 JSON'));
  }
}

/** Never infer assignments for an imported policy or an external inventory. */
export function layoutGrouping(
  layout: ScanLayout | undefined, method: GroupingMethod | undefined,
  policy: PolicyDocument | undefined, inventory: boolean,
) {
  const mapped = !!layout?.definition.groupBy.length && !inventory;
  const peers = mapped && !policy && (method === undefined || method === 'inventory');
  const advisory = mapped && policy?.version === 3;
  const attributes = !!layout?.definition.patterns.length && !inventory && !policy &&
    (method === 'site' || method === 'role' || method === 'site-role');
  return { peers, advisory, attributes };
}

export function layoutSummary(
  layout: ScanLayout, root: string, files: readonly string[], excluded: string[],
  grouping: ReturnType<typeof layoutGrouping>, collectConsistency: boolean,
) {
  const { definition } = layout;
  const counts = { excluded: excluded.length, mapped: 0, unmatched: 0, ambiguous: 0, incomplete: 0 };
  const paths = Array.from(new Set(files), file => {
    const row = mapLayoutPath(definition, directoryCaptureId(root, file));
    counts[row.status]++;
    return row;
  });
  const applied = !collectConsistency ? 'scan' : grouping.peers ? 'peers'
    : grouping.advisory ? 'advisory' : grouping.attributes ? 'attributes' : 'scan';
  return {
    source: layout.automatic ? REPOSITORY_LAYOUT_FILE : '--layout',
    applied, groupBy: definition.groupBy, counts, excluded, paths,
  };
}

export function formatLayoutSummary(summary: ReturnType<typeof layoutSummary>): string {
  const { applied, groupBy, counts, paths } = summary;
  const lines = ['Repository layout · ' + summary.source,
    '  Paths skipped by repository layout · ' + counts.excluded + ' (each skipped folder counts once)',
    '  ' + counts.mapped + ' mapped · ' + counts.unmatched + ' unmatched · ' +
      counts.ambiguous + ' ambiguous · ' + counts.incomplete + ' missing group fields'];
  if (applied === 'peers' || applied === 'advisory') {
    lines.push('  ' + (applied === 'peers' ? 'Peer groups' : 'Independent peer comparison') +
      ' · platform + ' + groupBy.join(' + '));
  } else if (applied === 'attributes') lines.push('  Using site or role from mapped folders');
  else if (groupBy.length) lines.push('  Layout grouping is inactive for this scan.');
  for (const row of paths) {
    if (row.status !== 'mapped') {
      const path = row.path.replace(/[\p{Cc}\u2028-\u202e\u2066-\u2069]/gu, ' ');
      lines.push('  ' + row.status + ' · ' + path + ' · ' + row.reason);
    }
  }
  return lines.join('\n');
}
