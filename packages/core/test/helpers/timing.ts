// packages/core/test/helpers/timing.ts
//
// Timing for performance tests. A wall-clock limit set near the typical
// runtime fails under CPU contention although nothing regressed, so those
// tests time two input sizes and compare them: see `scalingRatio`.

/** Median duration in ms of `fn` over `runs` timed runs, after `warm` untimed ones. */
export function medianMs(fn: () => unknown, runs = 5, warm = 1): number {
  for (let i = 0; i < warm; i++) fn();
  const times: number[] = [];
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    fn();
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  const mid = times.length >> 1;
  const m = times.length % 2 ? times[mid] : ((times[mid - 1] ?? 0) + (times[mid] ?? 0)) / 2;
  return m ?? 0;
}

/**
 * Time of the 4N input over the time of the N input (the small time is floored
 * at 5 ms so timer noise on a fast case cannot inflate it). Linear work gives
 * about 4 and quadratic work about 16; tests assert it stays below 10.
 */
export function scalingRatio(small: () => unknown, big: () => unknown, runs = 5, warm = 1): { small: number; big: number; ratio: number } {
  const s = medianMs(small, runs, warm);
  const b = medianMs(big, runs, warm);
  return { small: s, big: b, ratio: b / Math.max(s, 5) };
}
