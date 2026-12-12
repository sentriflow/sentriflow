import { existsSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

export function windowsHostPathError(input: string): string | undefined {
  if (process.platform !== 'win32' && /^[a-z]:[\\/]/i.test(input)) {
    return `Cannot access Windows host path: ${input}. Use a path relative to the mounted directory or a /work/... path in Docker.`;
  }
  return undefined;
}

export function scanPathWithFallback(input: string): string {
  if (process.platform === 'win32' || isAbsolute(input) || input.startsWith('\\') ||
      !input.includes('\\') || existsSync(resolve(input))) {
    return input;
  }
  return input.replace(/\\/g, '/');
}
