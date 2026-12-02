/**
 * Pack Format Detection
 *
 * The open CLI loads plain JS/TS rule pack modules. Encrypted pack formats
 * (GRX2, legacy GRPX) are only readable through a plugin (decision 0004);
 * this module recognises them so they can be rejected with a clear error
 * instead of being imported as JavaScript.
 *
 * @module pack-detector
 */

import { open } from 'node:fs/promises';
import { extname } from 'node:path';
import { SentriflowConfigError } from '@sentriflow/core';
import { redactPath } from '../errorText';

/** Detected pack format. */
export type PackFormat = 'grx2' | 'grpx' | 'unencrypted';

/** Base priority of plain JS/TS packs given with --pack. */
export const UNENCRYPTED_PACK_PRIORITY = 100;

/** Message for pack files no loader can read. */
export const UNSUPPORTED_PACK_FORMAT_MESSAGE =
  'unsupported pack format (encrypted packs need the SentriFlow licensing plugin)';

/**
 * Error thrown for encrypted packs when no plugin loader handles them. The
 * message names the file without its directory (see errorText.ts); `details`
 * keeps the full path for programmatic callers.
 */
export class UnsupportedPackFormatError extends SentriflowConfigError {
  constructor(filePath: string) {
    super(`${UNSUPPORTED_PACK_FORMAT_MESSAGE}: ${redactPath(filePath)}`, { filePath });
    this.name = 'UnsupportedPackFormatError';
  }
}

const MAGIC: ReadonlyArray<readonly [string, PackFormat]> = [
  ['GRX2', 'grx2'],
  ['GRPX', 'grpx'],
];

const EXTENSIONS: Readonly<Record<string, PackFormat>> = {
  '.grx2': 'grx2',
  '.grpx': 'grpx',
};

/**
 * Read up to `length` leading bytes of a file.
 *
 * @throws Error with a readable message if the file is missing or unreadable
 */
export async function readPackHeader(filePath: string, length: number): Promise<Uint8Array> {
  let handle;
  try {
    handle = await open(filePath, 'r');
    const buffer = Buffer.alloc(length);
    const { bytesRead } = await handle.read(buffer, 0, length, 0);
    return buffer.subarray(0, bytesRead);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT') throw new Error(`Pack file not found: ${filePath}`);
    if (code === 'EACCES') throw new Error(`Permission denied reading pack file: ${filePath}`);
    throw error;
  } finally {
    await handle?.close();
  }
}

/**
 * Detect a pack's format from its magic bytes, falling back to its extension.
 */
export function detectPackFormat(filePath: string, header: Uint8Array): PackFormat {
  const magic = Buffer.from(header.subarray(0, 4)).toString('latin1');
  for (const [bytes, format] of MAGIC) {
    if (magic === bytes) return format;
  }
  return EXTENSIONS[extname(filePath).toLowerCase()] ?? 'unencrypted';
}

/** Whether a format needs a plugin to be read. */
export function isEncryptedPackFormat(format: PackFormat): boolean {
  return format !== 'unencrypted';
}
