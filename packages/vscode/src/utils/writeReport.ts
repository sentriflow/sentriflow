import { randomUUID } from 'node:crypto';
import type { BigIntStats } from 'node:fs';
import { lstat, open, rename, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join } from 'node:path';
import type { Uri } from 'vscode';

const networkPath = /^[\\/]{2}/;

export function isLocalFilePath(path: unknown): path is string {
  if (typeof path !== 'string' || !isAbsolute(path) || networkPath.test(path) || path.includes('\0')) return false;
  // Windows drive-relative roots and alternate data streams are not file destinations.
  return process.platform !== 'win32' || (/^[a-z]:[\\/]/i.test(path) && !path.slice(2).includes(':'));
}

export function isLocalReportFile(uri: Uri): boolean {
  return uri.scheme === 'file' && !uri.authority && isLocalFilePath(uri.fsPath) && !networkPath.test(uri.path);
}

const messages = {
  exists: 'The selected file already exists. Select it again to confirm replacement.',
  cleanup: 'Could not remove the incomplete report or policy. Check the selected folder.',
  changed: 'The destination changed while saving. Check the file and try again.',
  dirty: 'The destination has unsaved changes. Save or revert those edits first.',
  unsafe: 'Choose a writable, regular local file. Links and special files cannot be replaced.',
  input: 'Choose a different file. A scan input or repository layout cannot be replaced by an export.',
};

export class ReportWriteError extends Error {
  constructor(readonly reason: keyof typeof messages, cause?: unknown) {
    super(messages[reason], { cause });
  }
}

/** Create privately and exclusively. Only a selected, pinned regular file may
 * be replaced. Stage beside it and keep the old file intact until rename. */
export async function writeReport(
  destination: string,
  content: string | Uint8Array,
  validate: () => void,
  original?: BigIntStats,
): Promise<void> {
  validate();
  if (!isLocalFilePath(destination)) throw new Error('Choose a local file.');
  const path = original ? join(dirname(destination), '.sentriflow-' + randomUUID() + '.tmp') : destination;
  const file = await open(path, 'wx', 0o600).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'EEXIST') throw new ReportWriteError('exists', error);
    throw error;
  });

  let identity: { dev: bigint; ino: bigint } | undefined;
  try {
    try {
      identity = await file.stat({ bigint: true });
      validate();
      await file.writeFile(content);
    } catch (error) {
      // Retain the write or validation failure if closing also fails.
      await file.close().catch(() => {});
      throw error;
    }
    await file.close();
    validate();
    const current = await lstat(path, { bigint: true });
    validate();
    if (current.dev !== identity.dev || current.ino !== identity.ino || !current.isFile() ||
        current.nlink !== 1n || current.size !== BigInt(Buffer.byteLength(content))) {
      throw new ReportWriteError('changed');
    }
    if (original) {
      const latest = await lstat(destination, { bigint: true }).catch((error: NodeJS.ErrnoException) => {
        if (error.code === 'ENOENT') throw new ReportWriteError('changed', error);
        throw error;
      });
      validate();
      if (!latest.isFile() || latest.nlink !== 1n || latest.dev !== original.dev || latest.ino !== original.ino ||
          latest.size !== original.size || latest.mtimeNs !== original.mtimeNs || latest.ctimeNs !== original.ctimeNs) {
        throw new ReportWriteError('changed');
      }
      await rename(path, destination);
    }
  } catch (error) {
    if (!identity) throw new ReportWriteError('cleanup', error);
    try {
      const current = await lstat(path, { bigint: true });
      if (current.dev === identity.dev && current.ino === identity.ino) await unlink(path);
    } catch (cleanupError) {
      if ((cleanupError as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw new ReportWriteError('cleanup', new AggregateError([error, cleanupError]));
      }
    }
    throw error;
  }
}
