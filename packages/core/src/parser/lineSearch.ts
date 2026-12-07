// Forward searches over the lines of one parse, for the line that ends a free-text block (a banner's
// end delimiter, a certificate's `quit`). This module is not exported from the package.

/**
 * An index a search may read instead of scanning: searches of one `kind` share it. `units(line)`
 * lists the code units for which a line ends a search of this kind; a line that ends the search for
 * `unit` must list it, and listing more only costs a call of the search's test.
 */
export interface IndexedBy {
  kind: string;
  unit: string;
  units: (line: string) => readonly string[];
}

/**
 * Searches with the same key reuse earlier scans, so looking for the end of many unterminated blocks
 * with one end stays linear in the length of the text. Searches may also each have a different key
 * (one per banner delimiter): once the scans have read more than four times the text (an index costs
 * about as much to build as a few scans), a search that names an index reads only the lines its index
 * lists for its unit. Each kind's index is built once, from the `from` of its first search: the parser
 * searches with `from` never decreasing, which the index relies on (a test checks the parser's
 * searches).
 */
export class LineSearch {
  private readonly scans = new Map<string, { from: number; hit: number }>();
  /** Characters read by scans, each line counting one more than its length. */
  private read = 0;
  private readonly size: number;
  /** Per kind: for each code unit, the indexed lines that list it, ascending, once each. */
  private readonly indexes = new Map<string, Map<string, number[]>>();

  constructor(private readonly lines: readonly string[]) {
    this.size = lines.reduce((size, line) => size + line.length + 1, 0);
  }

  /**
   * Index of the first line at or after `from` that satisfies `test`, or -1. `key` must identify
   * `test`, and `by.kind` and `by.unit` must identify `by.units`.
   */
  next(key: string, from: number, test: (line: string) => boolean, by?: IndexedBy): number {
    const scan = this.scans.get(key);
    if (scan && from >= scan.from && (scan.hit === -1 || scan.hit >= from)) {
      return scan.hit;
    }
    let hit = -1;
    if (by && this.read > 4 * this.size) {
      let index = this.indexes.get(by.kind);
      if (!index) {
        this.indexes.set(by.kind, (index = new Map()));
        for (let j = from; j < this.lines.length; j++) {
          for (const unit of by.units(this.lines[j] ?? '')) {
            const listed = index.get(unit);
            if (!listed) index.set(unit, [j]);
            else if (listed.at(-1) !== j) listed.push(j);
          }
        }
      }
      const listed = index.get(by.unit) ?? [];
      for (let k = firstAtOrAfter(listed, from); k < listed.length; k++) {
        const j = listed[k] ?? 0;
        if (test(this.lines[j] ?? '')) {
          hit = j;
          break;
        }
      }
    } else {
      for (let j = from; j < this.lines.length; j++) {
        const line = this.lines[j] ?? '';
        this.read += line.length + 1;
        if (test(line)) {
          hit = j;
          break;
        }
      }
    }
    this.scans.set(key, { from, hit });
    return hit;
  }
}

/** The position of the first number in ascending `sorted` that is at least `value`. */
function firstAtOrAfter(sorted: readonly number[], value: number): number {
  let low = 0;
  let high = sorted.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if ((sorted[middle] ?? value) < value) low = middle + 1;
    else high = middle;
  }
  return low;
}
