import { constants } from 'node:fs';
import { lstat, mkdtemp, open, opendir, realpath, rmdir, stat, unlink } from 'node:fs/promises';
import { extname, isAbsolute, join, relative, sep } from 'node:path';
import { sanitizeConfig } from '@sentriflow/core';
import type { SanitizeResult } from '@sentriflow/core';
import { CONFIG_EXTENSIONS, isConfigFile, MAX_FILE_SIZE } from '../utils/helpers';

const EXTRA_CONFIG_EXTENSIONS = new Set(['.rsc', '.set']);
const IGNORED_FOLDERS = new Set(['.git', 'node_modules']);
const UTF8_TEXT = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

type FolderCandidate = { path: string; reason?: string };
export type SanitisedFolderEntry =
  | { source: string; output: string; needsReview: boolean }
  | { source: string; reason: string };

class CopyInputError extends Error {}

export function sanitizedCopyExtension(filename: string): string {
  const suffix = extname(filename).toLowerCase();
  return CONFIG_EXTENSIONS.has(suffix) || EXTRA_CONFIG_EXTENSIONS.has(suffix) ? suffix : '.cfg';
}

/** Uses the same sanitiser as the CLI, including free-text removal. */
export function sanitizeEditorText(text: string, vendorId?: string): SanitizeResult {
  if (text.length > MAX_FILE_SIZE || Buffer.byteLength(text, 'utf8') > MAX_FILE_SIZE) {
    throw new CopyInputError('The configuration exceeds the 500,000-byte limit.');
  }
  if (!text.trim()) throw new CopyInputError('The configuration is empty.');
  // Reject binary control bytes and unpaired surrogates while accepting tabs and line endings.
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uD800-\uDFFF]/u.test(text)) {
    throw new CopyInputError('The configuration contains binary data or invalid text.');
  }
  return sanitizeConfig(text, { vendorId });
}

export async function writeSanitizedCopy(destination: string, text: string): Promise<void> {
  let created = false;
  try {
    const file = await open(destination, 'wx', 0o600);
    created = true;
    try {
      await file.writeFile(text, 'utf8');
    } finally {
      await file.close();
    }
  } catch {
    if (created) {
      await unlink(destination).catch(() => {
        throw new Error('The incomplete copy could not be removed.');
      });
    }
    throw new Error('Could not create a new configuration copy.');
  }
}

async function readConfiguration(path: string): Promise<string> {
  // O_NONBLOCK also avoids waiting on a pipe substituted after directory enumeration.
  const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const info = await file.stat();
    if (!info.isFile() || info.nlink !== 1 || await realpath(path) !== path) {
      throw new CopyInputError('Links and special files are skipped.');
    }
    if (info.size > MAX_FILE_SIZE) {
      throw new CopyInputError('The configuration exceeds the 500,000-byte limit.');
    }
    // One extra byte detects growth after fstat while keeping every read bounded.
    const buffer = Buffer.allocUnsafe(info.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await file.read(buffer, length, buffer.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    if (length !== info.size) throw new CopyInputError('The file changed while it was being read.');
    try {
      return UTF8_TEXT.decode(buffer.subarray(0, length));
    } catch {
      throw new CopyInputError('The file is not valid UTF-8 text.');
    }
  } finally {
    await file.close();
  }
}

async function* findConfigurations(
  source: string,
  isCancelled: () => boolean,
): AsyncGenerator<FolderCandidate> {
  const pending = [source];
  while (pending.length > 0 && !isCancelled()) {
    const directory = pending.pop();
    if (!directory) break;
    try {
      if (await realpath(directory) !== directory) {
        yield { path: directory, reason: 'Links are skipped.' };
        continue;
      }
      for await (const entry of await opendir(directory)) {
        if (isCancelled()) return;
        const path = join(directory, entry.name);
        if (entry.isDirectory() && !IGNORED_FOLDERS.has(entry.name.toLowerCase())) {
          pending.push(path);
        } else if (entry.isFile() && (
          isConfigFile(entry.name) || EXTRA_CONFIG_EXTENSIONS.has(extname(entry.name).toLowerCase())
        )) {
          yield { path };
        } else {
          const reason = entry.isDirectory() ? 'Repository history and dependency folders are excluded.'
            : entry.isFile() ? 'The filename does not match a configuration format.'
            : 'Links and special files are skipped.';
          yield { path, reason };
        }
      }
    } catch {
      yield { path: directory, reason: 'Could not read this folder.' };
    }
  }
}

function isWithin(parent: string, child: string): boolean {
  const route = relative(parent, child);
  return route !== '..' && !route.startsWith(`..${sep}`) && !isAbsolute(route);
}

export async function sanitizeFolderCopies(
  source: string,
  destinationParent: string,
  isCancelled: () => boolean,
): Promise<{
  directory?: string;
  written: number;
  skipped: number;
  needsReview: number;
  cancelled: boolean;
  entries: SanitisedFolderEntry[];
}> {
  let sourceDirectory: string;
  let outputParent: string;
  try {
    if (!(await lstat(source)).isDirectory()) throw new Error();
    [sourceDirectory, outputParent] = await Promise.all([realpath(source), realpath(destinationParent)]);
    if (!(await stat(outputParent)).isDirectory()) throw new Error();
  } catch {
    throw new Error('Choose readable local source and destination folders.');
  }
  if (isWithin(sourceDirectory, outputParent)) {
    throw new Error('Choose an output folder outside the source folder.');
  }

  let directory: string | undefined;
  let written = 0;
  const entries: SanitisedFolderEntry[] = [];
  let copyNumber = 0;
  try {
    for await (const candidate of findConfigurations(sourceDirectory, isCancelled)) {
      if (isCancelled()) break;
      const source = relative(sourceDirectory, candidate.path) || '.';
      if (candidate.reason) {
        entries.push({ source, reason: candidate.reason });
        continue;
      }

      let result: SanitizeResult;
      try {
        result = sanitizeEditorText(await readConfiguration(candidate.path));
      } catch (error) {
        entries.push({ source, reason: error instanceof CopyInputError ? error.message : 'Could not read or sanitise the configuration.' });
        continue;
      }
      if (isCancelled()) break;

      directory ??= await mkdtemp(join(outputParent, 'sentriflow-sanitised-'));
      if (isCancelled()) break;
      const output = `config-${++copyNumber}${sanitizedCopyExtension(candidate.path)}`;
      try {
        await writeSanitizedCopy(join(directory, output), result.text);
        written++;
        entries.push({ source, output, needsReview: result.report.notices.length > 0 });
      } catch {
        entries.push({ source, reason: 'Could not write the copy.' });
      }
    }
  } catch {
    if (written === 0) throw new Error('Could not create folder copies.');
    entries.push({ source: '.', reason: 'The remaining folder copies could not be created.' });
  } finally {
    if (directory && written === 0) {
      await rmdir(directory).catch(() => {
        throw new Error('The empty output folder could not be removed.');
      });
      directory = undefined;
    }
  }
  const needsReview = entries.filter((entry) => 'output' in entry && entry.needsReview).length;
  return { directory, written, skipped: entries.length - written, needsReview, cancelled: isCancelled(), entries };
}
