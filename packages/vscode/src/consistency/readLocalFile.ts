import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { ConsistencyPolicyError } from '@sentriflow/core';
import { isLocalFilePath } from '../utils/writeReport';

/** Bounded, identity-checked read for local policies and the captures behind a draft. */
export async function readLocalFile(path: string, maximum: number, validate: () => void, invalidFile: string) {
  validate();
  if (!isLocalFilePath(path)) throw new ConsistencyPolicyError(invalidFile);
  const info = await lstat(path);
  validate();
  if (!info.isFile() || info.size > maximum) {
    throw new ConsistencyPolicyError(invalidFile);
  }
  // Pin the file handle and bound the read even if the file is replaced or grows.
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  let buffer: Buffer;
  const sameFile = (actual: typeof info) => actual.isFile() && actual.dev === info.dev && actual.ino === info.ino &&
    actual.size === info.size && actual.mtimeMs === info.mtimeMs && actual.ctimeMs === info.ctimeMs;
  const changed = () => new ConsistencyPolicyError('A file changed while being read. Select it again.');
  try {
    validate();
    const actual = await file.stat();
    validate();
    if (!sameFile(actual)) throw changed();
    buffer = Buffer.alloc(info.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, offset);
      validate();
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset !== info.size || !sameFile(await file.stat())) throw changed();
  } finally { await file.close(); }
  validate();
  return buffer.subarray(0, info.size);
}
