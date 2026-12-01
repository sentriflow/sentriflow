/** Shared command-line options for the corpus scripts. */

import { join } from 'path';

export interface CorpusArgs {
  manifest: string;
  cache: string;
  out: string;
  /** Restrict to these source ids. */
  only?: Set<string>;
}

export class CorpusArgsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CorpusArgsError';
  }
}

export function parseArgs(argv: string[]): CorpusArgs {
  const args: CorpusArgs = {
    manifest: join(import.meta.dir, 'corpus.json'),
    cache: '.corpus-cache',
    out: '',
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag !== '--manifest' && flag !== '--cache' && flag !== '--out' && flag !== '--only') {
      throw new CorpusArgsError(`unknown option: ${flag ?? ''}`);
    }
    if (value === undefined) throw new CorpusArgsError(`${flag} needs a value`);
    i++;
    if (flag === '--only') args.only = new Set(value.split(',').filter(Boolean));
    else if (flag === '--manifest') args.manifest = value;
    else if (flag === '--cache') args.cache = value;
    else args.out = value;
  }
  if (args.out === '') args.out = join(args.cache, 'results');
  return args;
}
