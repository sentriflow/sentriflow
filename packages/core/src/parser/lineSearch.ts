// Forward searches over the lines of one parse, for the line that ends a free-text block (a banner's
// end delimiter, an Arista banner's `EOF`). This module is not exported from the package.

/**
 * An index a search may read instead of scanning: searches of one `kind` share it. `units(line)`
 * lists, once each, the codes of the UTF-16 code units for which a line ends a search of this kind; a
 * line that ends the search for `unit` must list it, and listing more only costs a call of the
 * search's test.
 */
export interface IndexedBy {
  kind: string;
  unit: number;
  units: (line: string) => Iterable<number>;
}

/**
 * Searches with the same key reuse earlier scans, so looking for the end of many unterminated blocks
 * with one end stays linear in the length of the text. Searches may also each have a different key
 * (one per banner delimiter): once the scans have read more than four times the text, a search that
 * names an index reads only the lines its index lists for its unit. Building an index visits each
 * code unit once but costs far more per unit than a scan. It holds one number for each distinct code
 * unit of each indexed line, so at most one per code unit of the text. The budget keeps a text with a
 * few unterminated banners from building one. Known limit, linear but with a large constant: on 10 MB
 * of text whose lines each hold many distinct characters, after five or more unterminated banners with
 * different delimiters, a parse takes about 20 times as long as a normal parse and peaks at about
 * 0.5 GB. Each kind's index is built once, from the `from` of its first search: the parser
 * searches with `from` never decreasing, which the index relies on (a test checks the parser's
 * searches).
 */
export class LineSearch {
  readonly #scans = new Map<string, { from: number; hit: number }>();
  /** Characters read by scans, each line counting one more than its length. */
  #read = 0;
  readonly #size: number;
  /** Per kind: for each code unit's code, the indexed lines that list it, ascending. */
  readonly #indexes = new Map<string, Map<number, number[]>>();

  readonly #lines: readonly string[];

  constructor(lines: readonly string[]) {
    this.#lines = lines;
    this.#size = lines.reduce((size, line) => size + line.length + 1, 0);
  }

  /**
   * Index of the first line at or after `from` that satisfies `test`, or -1. `key` must identify
   * `test`, and `by.kind` and `by.unit` must identify `by.units`.
   */
  next(key: string, from: number, test: (line: string) => boolean, by?: IndexedBy): number {
    const scan = this.#scans.get(key);
    if (scan && from >= scan.from && (scan.hit === -1 || scan.hit >= from)) {
      return scan.hit;
    }
    let hit = -1;
    if (by && this.#read > 4 * this.#size) {
      let index = this.#indexes.get(by.kind);
      if (!index) {
        this.#indexes.set(by.kind, (index = new Map()));
        for (let j = from; j < this.#lines.length; j++) {
          for (const unit of by.units(this.#lines[j] ?? '')) {
            const listed = index.get(unit);
            if (listed) listed.push(j);
            else index.set(unit, [j]);
          }
        }
      }
      const listed = index.get(by.unit) ?? [];
      for (let k = firstAtOrAfter(listed, from); k < listed.length; k++) {
        const j = listed[k] ?? 0;
        if (test(this.#lines[j] ?? '')) {
          hit = j;
          break;
        }
      }
    } else {
      for (let j = from; j < this.#lines.length; j++) {
        const line = this.#lines[j] ?? '';
        this.#read += line.length + 1;
        if (test(line)) {
          hit = j;
          break;
        }
      }
    }
    this.#scans.set(key, { from, hit });
    return hit;
  }
}

/** The position of the first number in ascending `sorted` that is at least `value`. */
export function firstAtOrAfter(sorted: readonly number[], value: number): number {
  let low = 0;
  let high = sorted.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if ((sorted[middle] ?? value) < value) low = middle + 1;
    else high = middle;
  }
  return low;
}
