import { lstat, open, unlink } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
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

export class ReportWriteError extends Error {
  constructor(readonly reason: 'exists' | 'cleanup', cause: unknown) {
    super(reason, { cause });
  }
}

/** Create a private report without overwriting another file at the destination. */
export async function writeReport(
  path: string,
  content: string | Uint8Array,
  validate: () => void,
): Promise<void> {
  validate();
  if (!isLocalFilePath(path)) throw new Error('Choose a local file.');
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
    if (current.dev !== identity.dev || current.ino !== identity.ino) throw new Error('The destination changed while saving.');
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
