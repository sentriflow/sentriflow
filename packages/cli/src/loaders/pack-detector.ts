/**
 * Pack Format Checks
 *
 * The CLI loads rule packs that are JS/TS modules (`.js`, `.ts`, `.mjs`,
 * `.cjs`). A plugin can register a loader for other formats; a `--pack` file
 * that no loader claims and that is not a JS/TS module is rejected with a
 * clear error instead of being imported.
 *
 * @module pack-detector
 */

import { open } from 'node:fs/promises';
import { extname } from 'node:path';
import { ALLOWED_CONFIG_EXTENSIONS, SentriflowConfigError } from '@sentriflow/core';
import { redactPath } from '../errorText';

/** Base priority of plain JS/TS packs given with --pack. */
export const PLAIN_PACK_PRIORITY = 100;

/** Message for pack files no loader can read. */
export const UNSUPPORTED_PACK_FORMAT_MESSAGE = 'unsupported pack format';

/**
 * Error thrown for a pack file that is not a JS/TS module when no plugin
 * loader handles it. The message names the file without its directory (see
 * errorText.ts); `details` keeps the full path for programmatic callers.
 */
export class UnsupportedPackFormatError extends SentriflowConfigError {
  constructor(filePath: string) {
    super(`${UNSUPPORTED_PACK_FORMAT_MESSAGE}: ${redactPath(filePath)}`, { filePath });
    this.name = 'UnsupportedPackFormatError';
  }
}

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

/** Whether the CLI can load the file itself as a JS/TS rule pack module. */
export function isPlainPackFile(filePath: string): boolean {
  return ALLOWED_CONFIG_EXTENSIONS.includes(extname(filePath).toLowerCase());
}
