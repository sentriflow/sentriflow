export const DETECTION_SAMPLE = 2000;

/**
 * Most leading comment text skipped to reach the configuration. Oxidized
 * backups put `show version` and inventory output (16 KB on a modular switch)
 * as comments before it.
 */
const MAX_COMMENT_PREAMBLE = 256 * 1024;

/** A blank line, or a whole-line comment in one of the supported CLIs (`!`, `#`, `;`, `//`). */
const PREAMBLE_LINE = /^[ \t]*(?:!|#|;|\/\/|\r?$)/;

/**
 * Offset of the first line that is neither blank nor a comment, or -1 when
 * none starts within the first MAX_COMMENT_PREAMBLE characters.
 */
export function configurationStart(configText: string): number {
  let offset = 0;
  while (offset < configText.length && offset <= MAX_COMMENT_PREAMBLE) {
    const newline = configText.indexOf('\n', offset);
    const end = newline === -1 ? configText.length : newline;
    if (!PREAMBLE_LINE.test(configText.slice(offset, end))) return offset;
    if (newline === -1) break;
    offset = newline + 1;
  }
  return -1;
}

/**
 * The text the detection patterns read: the first DETECTION_SAMPLE
 * characters of configuration, with the comment lines before them (a
 * leading comment preamble is skipped, up to MAX_COMMENT_PREAMBLE). When the
 * preamble is longer than DETECTION_SAMPLE, only its first DETECTION_SAMPLE
 * characters are kept, so the sample stays under 2 * DETECTION_SAMPLE + 1.
 * Version headers in the first comments (`# TiMOS-...`) are still seen; a
 * text that starts with configuration reads the same sample as before.
 */
export function detectionSample(
  configText: string,
  onSegment?: (sourceStart: number, sampleStart: number, length: number) => void,
): string {
  const start = configurationStart(configText);
  if (start <= DETECTION_SAMPLE) {
    const sample = wholeLines(configText, 0, Math.max(start, 0) + DETECTION_SAMPLE);
    onSegment?.(0, 0, sample.length);
    return sample;
  }
  const prefix = wholeLines(configText, 0, DETECTION_SAMPLE);
  const body = wholeLines(configText, start, DETECTION_SAMPLE);
  onSegment?.(0, 0, prefix.length);
  onSegment?.(start, prefix.length + 1, body.length);
  return prefix + '\n' + body;
}

/** Longest partial last line that is left out of the detection sample. */
const MAX_PARTIAL_LINE = 256;

/**
 * `length` characters of `text` from `from`, without a last line the cut
 * would leave partial. Half a line is not what the device wrote: `interface
 * Ethernet1/0` cut to `interface Ethernet1` reads as another platform, so the
 * answer would depend on where the cut falls. Only a short tail is
 * left out: when the line the cut falls in started more than
 * MAX_PARTIAL_LINE characters before it (minified XML, a long `config` or
 * `comment=` line), the sample is cut as before, so the platform's markers
 * on that line are still read.
 */
export function wholeLines(text: string, from: number, length: number): string {
  const end = from + length;
  if (end >= text.length) return text.slice(from);
  if (text[end] === '\n' || text[end] === '\r' || text[end - 1] === '\n') return text.slice(from, end);
  const lastBreak = text.lastIndexOf('\n', end - 1);
  return lastBreak <= from || lastBreak < end - MAX_PARTIAL_LINE ? text.slice(from, end) : text.slice(from, lastBreak + 1);
}
