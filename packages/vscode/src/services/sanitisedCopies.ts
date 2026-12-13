import { constants } from 'node:fs';
import { lstat, mkdtemp, open, opendir, realpath, rmdir, stat, unlink } from 'node:fs/promises';
import { extname, isAbsolute, join, relative, sep } from 'node:path';
import { sanitizeConfig } from '@sentriflow/core';
import type { SanitizeResult } from '@sentriflow/core';
import { CONFIG_EXTENSIONS, isConfigFile, MAX_FILE_SIZE } from '../utils/helpers';

const EXTRA_CONFIG_EXTENSIONS = new Set(['.rsc', '.set']);
const IGNORED_FOLDERS = new Set(['.git', 'node_modules']);
const UTF8_TEXT = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function sanitizedCopyExtension(filename: string): string {
  const suffix = extname(filename).toLowerCase();
  return CONFIG_EXTENSIONS.has(suffix) || EXTRA_CONFIG_EXTENSIONS.has(suffix) ? suffix : '.cfg';
}

/** Uses the same sanitiser as the CLI, including free-text removal. */
export function sanitizeEditorText(text: string, vendorId?: string): SanitizeResult {
  if (text.length > MAX_FILE_SIZE || Buffer.byteLength(text, 'utf8') > MAX_FILE_SIZE) {
    throw new Error('The configuration exceeds the editor size limit.');
  }
  // Reject binary control bytes and unpaired surrogates while accepting tabs and line endings.
  // eslint-disable-next-line no-control-regex
  if (!text.trim() || /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uD800-\uDFFF]/u.test(text)) {
    throw new Error('The configuration must be non-empty UTF-8 text.');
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
    if (!info.isFile() || info.nlink !== 1 || info.size > MAX_FILE_SIZE || await realpath(path) !== path) {
      throw new Error('The configuration file cannot be read.');
    }
    // One extra byte detects growth after fstat while keeping every read bounded.
    const buffer = Buffer.allocUnsafe(info.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await file.read(buffer, length, buffer.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    if (length !== info.size) throw new Error('The configuration file changed while being read.');
    return UTF8_TEXT.decode(buffer.subarray(0, length));
  } finally {
    await file.close();
  }
}

async function* findConfigurations(
  source: string,
  isCancelled: () => boolean,
): AsyncGenerator<string | undefined> {
  const pending = [source];
  while (pending.length > 0 && !isCancelled()) {
    const directory = pending.pop();
    if (!directory) break;
    try {
      if (await realpath(directory) !== directory) {
        yield undefined;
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
          yield path;
        } else {
          yield undefined;
        }
      }
    } catch {
      if (directory === source) throw new Error('Could not read the source folder.');
      yield undefined;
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
): Promise<{ directory?: string; written: number; skipped: number; needsReview: number; cancelled: boolean }> {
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
  let skipped = 0;
  let needsReview = 0;
  let copyNumber = 0;
  try {
    for await (const path of findConfigurations(sourceDirectory, isCancelled)) {
      if (isCancelled()) break;
      if (!path) {
        skipped++;
        continue;
      }

      let result: SanitizeResult;
      try {
        result = sanitizeEditorText(await readConfiguration(path));
      } catch {
        skipped++;
        continue;
      }
      if (isCancelled()) break;

      directory ??= await mkdtemp(join(outputParent, 'sentriflow-sanitised-'));
      if (isCancelled()) break;
      const extension = sanitizedCopyExtension(path);
      try {
        await writeSanitizedCopy(join(directory, `config-${++copyNumber}${extension}`), result.text);
        written++;
        if (result.report.notices.length > 0) needsReview++;
      } catch {
        skipped++;
      }
    }
  } catch {
    if (written === 0) throw new Error('Could not create folder copies.');
    skipped++;
  } finally {
    if (directory && written === 0) {
      await rmdir(directory).catch(() => {
        throw new Error('The empty output folder could not be removed.');
      });
      directory = undefined;
    }
  }
  return { directory, written, skipped, needsReview, cancelled: isCancelled() };
}
