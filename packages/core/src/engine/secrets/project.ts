// packages/core/src/engine/secrets/project.ts
//
// Projections: a line, words or parameters with their secret values replaced by the mask. Every
// projection reads the secrets of a line from `lineSecrets` (spans.ts), the one finder; nothing here
// reads the keyword tables.
//
// Engine-wide secret masking. Every result of every rule leaves
// the engine with its message and nodeId masked, so a rule that is not
// secret aware cannot print a key, password or SNMP community (CWE-532).
//
// - `maskSecretText` masks a configuration line, fail closed: once a secret
//   keyword (password, secret, key ..., SNMP community, of any supported
//   vendor) is found, everything from its value to the end of the line is
//   replaced by one mask. Only storage type words right after the keyword
//   (`0`, `7`, `sha512`, `cipher`, `simple` ...) stay visible, and only while
//   a value follows them. Hashes, encrypted blobs (`$9$...`, `ENC ...`), URL
//   passwords and XML secret elements are masked anywhere. It is applied to
//   node ids and engine logs.
// - A result's message and remediation are masked by the secret values of
//   the lines the result reports on (the node the rule checked, the nodes on
//   the result's line and its node id): those values are masked wherever they
//   appear, and nothing else. Words of other lines, and the rule's own text,
//   stay as the rule wrote them.

import { quotedStrings } from '../../parser/lexLine';
import { asciiLower } from './tokens';
import { BLOBS, BLOB_HINT, CDATA_OPEN, PEM_ARMOR, PIECE_SPLIT, URL_PASSWORD, WHOLE_BLOBS, XML_SECRET } from './keywords';
import { type DeactivationMarker, type LineSecrets, type SecretLineContext, type SecretSpan, addPieces, blobSpans, classicSrosAlgorithmOf, deactivationMarkerAt, isSeparatorAt, isXmlSecret, lineSecrets, patternSpans, pieceSpans, pieceTexts, sameSpellingSyntax } from './spans';

/** Replaces a secret value in messages and node ids. */
export const SECRET_MASK = '****';

/**
 * Offset in `line` where its first secret starts (`secretSpans`), or where
 * the value of its first secret keyword does when that is earlier (the
 * opening quote of a quoted value, the options after a default community
 * name); -1 when the line holds no secret. A secret that starts inside a word
 * (the password of `ftp://user:<pw>@host`) moves it to the word's start, so
 * no part of a word is left before the mask. Masking from there to the end of
 * the line shows none of them.
 */
export const secretValueOffset = (line: string, context: SecretLineContext = {}): number => {
  const { spans, from } = lineSecrets(line, context, true);
  const span = spans[0];
  if (!span || (from >= 0 && from <= span.start)) return from;
  let first = span.start;
  while (first > 0 && !isSeparatorAt(line, first - 1)) first--;
  return from < 0 ? first : Math.min(first, from);
};

/** `text` with URL passwords masked, for a message: done before anything else, which could cut a URL at its password. */
export const maskUrls = (text: string): string =>
  text.includes('://') ? text.replace(URL_PASSWORD, (_m, head: string) => `${head}${SECRET_MASK}@`) : text;

/**
 * A message masked by the secret words of its lines and by the patterns: on the message with its URL
 * passwords masked, each of `pieces` wherever it stands (`maskPieces`), and each blob (without the storage
 * word it starts with) and the text of each secret XML element; and, with `quoted`, the pieces inside its
 * quoted strings (`hideQuotedPieces`). All are found on the same text and masked together, so masking one
 * never breaks the pattern or the piece another one would find.
 */
export const maskMessage = (value: string, pieces: ReadonlySet<string>, quoted?: ReadonlySet<string>): string => {
  const text = maskUrls(value);
  // most messages hold no secret word and no pattern
  if (pieces.size === 0 && (quoted === undefined || quoted.size === 0) && !BLOB_HINT.test(text) && !text.includes('</')) return text;
  const hidden = new Uint8Array(text.length);
  let any = quoted !== undefined && quoted.size > 0 && hideQuotedPieces(text, quoted, hidden);
  for (const [a, b] of pieceSpans(text, pieces)) {
    hidden.fill(1, a, b);
    any = true;
  }
  for (const blob of blobSpans(text)) {
    hidden.fill(1, blob.start, blob.end);
    any = true;
  }
  if (text.includes('</') && hideXmlTexts(text, hidden)) any = true;
  return any ? maskRuns(text, hidden) : text;
};

/**
 * Marks in `hidden` all the text of each secret XML element of `text`, with the CDATA section around it
 * (an element's span is the text inside the section), and returns whether it marked any.
 */
const hideXmlTexts = (text: string, hidden: Uint8Array): boolean => {
  let any = false;
  for (const m of text.matchAll(XML_SECRET)) {
    const name = m[1] ?? '';
    const inner = m[3] ?? '';
    if (!isXmlSecret(name, inner)) continue;
    const start = m.index + 1 + name.length + (m[2] ?? '').length + 1;
    hidden.fill(1, start, start + inner.length);
    any = true;
  }
  return any;
};

/** `text` with the blobs and secret XML elements of a message masked wherever they stand. */
export const maskAnywhere = (text: string): string => {
  let out = text;
  if (BLOB_HINT.test(out)) {
    for (const re of BLOBS) {
      out = out.replace(re, (m) => {
        if (m.startsWith('ENC')) return `ENC ${SECRET_MASK}`;
        if (m.startsWith('7')) return `7 ${SECRET_MASK}`;
        return SECRET_MASK;
      });
    }
  }
  out = maskUrls(out);
  if (out.includes('</')) {
    out = out.replace(XML_SECRET, (m, name: string, attrs: string | undefined, text: string) =>
      isXmlSecret(name, text) ? `<${name}${attrs ?? ''}>${SECRET_MASK}</${name}>` : m
    );
  }
  return out;
};

/**
 * `line` as the text projection masks it, given its secrets: everything from
 * where its first keyword value starts (`LineSecrets.from`) to the end is one
 * mask, and each span before that is masked where it stands, with its tail.
 */
export const maskTextOf = (line: string, { spans, from }: LineSecrets): string => {
  if (spans.length === 0 && from < 0) return line;
  const hidden = new Uint8Array(line.length);
  for (const span of spans) hidden.fill(1, span.start, span.tail ?? span.end);
  if (line.includes(CDATA_OPEN)) hideXmlTexts(line, hidden);
  if (from >= 0) hidden.fill(1, from);
  return maskRuns(line, hidden);
};

/** `line` with each run of `hidden` characters replaced by one mask. */
const maskRuns = (line: string, hidden: Uint8Array): string => {
  let out = '';
  let at = 0;
  for (let i = 0; i < line.length; i++) {
    if (hidden[i] !== 1 || (i > 0 && hidden[i - 1] === 1)) continue;
    let end = i;
    while (end < line.length && hidden[end] === 1) end++;
    out += `${line.slice(at, i)}${SECRET_MASK}`;
    at = end;
  }
  return out + line.slice(at);
};

const eachLine = (text: string, mask: (line: string) => string): string =>
  text.includes('\n') ? text.split('\n').map(mask).join('\n') : mask(text);

/**
 * `text` with every secret masked, fail closed: on each line, everything
 * from the value of the first secret keyword to the end of the line is one
 * mask (`username admin password 0 ****`, `snmp-server community ****`);
 * hashes, encrypted blobs, URL passwords and XML secret elements are masked
 * anywhere. Text without a secret is returned unchanged.
 */
export const maskSecretText = (text: string, context: SecretLineContext = {}): string =>
  eachLine(text, (line) => maskTextOf(line, lineSecrets(line, context, true)));

const shown = (param: string): string => (param === '' || /\s/.test(param) ? `"${param}"` : param);

/**
 * A command's `params` up to `from`, then one mask for `params[from]` to the
 * end: the masked form of a line whose secret value starts at `params[from]`.
 * A parameter that holds whitespace (a quoted value) is shown in quotes.
 */
export const maskSecretParams = (params: readonly string[], from: number): string =>
  [...params.slice(0, from).map(shown), SECRET_MASK].join(' ');

/**
 * The secret words of a line's spans, lower case, for masking a message by
 * them: each piece of a span's text long enough to be a secret and not a
 * keyword or placeholder (every piece of a word of a line password; a
 * storage word only where a value starts), the pieces of its tail, and those
 * of each URL password, XML element and blob on the line.
 */
export function spanPieces(line: string, spans: readonly SecretSpan[], whole = false): string[] {
  const pieces = new Set<string>();
  // PEM armour is no piece (`pieceTexts`)
  const textsOf = pieceTexts(line);
  const add = (start: number, end: number, value: boolean, every: boolean): void => {
    for (const text of textsOf(start, end)) addPieces(text, pieces, value, every);
  };
  for (const span of spans) {
    add(span.start, span.end, span.later !== true, span.word === true);
    if (span.tail !== undefined && span.tail > span.end) add(span.end, span.tail, false, false);
  }
  // a URL password, XML element or blob a span holds is a piece of its own too (`password=ftp://u:<pw>@h/`)
  if (spans.length > 0) for (const span of patternSpans(line)) addPieces(line.slice(span.start, span.end), pieces, true);
  // a line that is all part of another secret's value (`LineSecrets.whole`): its words whole, also without
  // their quotes, as a parameter prints them (`"Ab12"Cd34` is `Ab12Cd34`), with or without a span
  if (whole || spans.some((span) => span.whole === true)) addPieces(line.replace(PEM_ARMOR, ' '), pieces, false);
  return [...pieces];
}

/**
 * `text` with every listed piece masked where it stands as a whole word
 * (between characters that separate words) or as a whole run of name
 * characters (`[a-z0-9_-]`). Linear in the text length.
 */
export const maskPieces = (text: string, pieces: ReadonlySet<string>): string => maskSpans(text, pieceSpans(text, pieces));

/** Masks the pieces of a structured ID, keeping its one proved syntax word at its existing offset. @internal */
export const maskIdPieces = (text: string, pieces: ReadonlySet<string>, syntax: readonly [number, number]): string =>
  maskSpans(text, pieceSpans(text, pieces).filter(([start, end]) => start !== syntax[0] || end !== syntax[1]));

/** `text` with each of `spans` (in order, not overlapping) replaced by the mask. */
const maskSpans = (text: string, spans: ReadonlyArray<readonly [number, number]>): string => {
  if (spans.length === 0) return text;
  let out = '';
  let last = 0;
  for (const [a, b] of spans) {
    out += text.slice(last, a) + SECRET_MASK;
    last = b;
  }
  return out + text.slice(last);
};

/** Whether the text inside a quoted string is made only of `pieces` (ignoring case). */
const isPiecesOnly = (text: string, pieces: ReadonlySet<string>): boolean => {
  const inner = asciiLower(text);
  const words = inner.split(PIECE_SPLIT).filter((w) => w !== '');
  return pieces.has(inner) || (words.length > 0 && words.every((w) => pieces.has(w)));
};

/**
 * Marks in `masked` the pieces inside the quoted strings of `text`, and returns whether it marked any: a quoted string
 * made only of `pieces` (ignoring case) is masked whole inside its quotes,
 * and in any other a piece is masked where it stands as a word. A quote
 * inside a word (`19"`, `l'admin`) can shift which quotes pair up, so the
 * strings are read every way at once, on the text as given: each one the
 * line lexer reads, and the text between each two neighbouring quotes of one
 * kind on one line. The quotes stay.
 */
const hideQuotedPieces = (text: string, pieces: ReadonlySet<string>, masked: Uint8Array): boolean => {
  let any = false;
  const consider = (start: number, end: number): void => {
    // `start` and `end` are the offsets of the two quotes
    if (end - start < 2) return;
    const inside = text.slice(start + 1, end);
    if (isPiecesOnly(inside, pieces)) {
      masked.fill(1, start + 1, end);
      any = true;
      return;
    }
    for (const [a, b] of pieceSpans(inside, pieces)) {
      masked.fill(1, start + 1 + a, start + 1 + b);
      any = true;
    }
  };
  for (const { start, end } of quotedStrings(text)) consider(start, end - 1);
  let lastDouble = -1;
  let lastSingle = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10 || c === 13) {
      lastDouble = -1;
      lastSingle = -1;
    } else if (c === 34) {
      if (lastDouble >= 0) consider(lastDouble, i);
      lastDouble = i;
    } else if (c === 39) {
      if (lastSingle >= 0) consider(lastSingle, i);
      lastSingle = i;
    }
  }
  return any;
};

/**
 * `line` as the word projection masks it, given its spans: each piece of the
 * spans and their tails (`spanPieces`) wherever it stands on the line, with
 * the separators between them kept (`****=****`, `"**** ****"`, and the
 * `SECRET-DATA` of `"...; ## SECRET-DATA"` but not `##`); each blob, URL
 * password and XML element whole. Masked characters next to each other are
 * one mask.
 */
const maskWordsOf = (
  line: string,
  spans: readonly SecretSpan[],
  nodePieces: readonly ReadonlySet<string>[] = [],
  deactivation?: DeactivationMarker,
  xmlOpener?: NonNullable<LineSecrets['xmlOpener']>
): string => {
  if (spans.length === 0 && !deactivation && !xmlOpener) return nodePieces.reduce(maskPieces, line);
  let syntax: Map<number, number> | undefined;
  let classicAuth: SecretSpan | undefined;
  for (const span of spans) {
    const range = sameSpellingSyntax(span);
    if (range) (syntax ??= new Map()).set(range[0], range[1]);
    if (classicSrosAlgorithmOf(span)) classicAuth = span;
  }
  if (classicAuth) {
    const range = classicSrosAlgorithmOf(classicAuth);
    // Only the new slot may be excluded. Earlier spans can independently contribute the same piece.
    if (range && !spanPieces(line, spans.filter((span) => span !== classicAuth)).includes(asciiLower(line.slice(...range)))) {
      (syntax ??= new Map()).set(range[0], range[1]);
    }
  }
  const pieces = new Set(spanPieces(line, spans));
  const positional = syntax !== undefined || deactivation !== undefined;
  if (positional) for (const source of nodePieces) for (const piece of source) pieces.add(piece);
  const hidden = new Uint8Array(line.length);
  for (const [a, b] of pieceSpans(line, pieces)) if (syntax?.get(a) !== b) hidden.fill(1, a, b);
  for (const span of spans) if (span.kind !== 'value' && span.kind !== 'community') hidden.fill(1, span.start, span.end);
  // each URL password, XML element and blob whole, also inside a keyword value's span (`name="a"><phash>b="c</phash>`)
  // and with what a blob pattern runs on over (`$1$...</phash>`)
  for (const span of patternSpans(line)) hidden.fill(1, span.start, span.end);
  if (line.includes(CDATA_OPEN)) hideXmlTexts(line, hidden);
  if (xmlOpener) hidden.fill(1, xmlOpener.start, xmlOpener.end);
  if (deactivation) hidden.fill(0, deactivation[0], deactivation[1]);
  const masked = maskRuns(line, hidden);
  return positional ? masked : nodePieces.reduce(maskPieces, masked);
};

/**
 * `text` with the secret words of each of its lines masked and everything
 * else kept (`snmp-server community **** RO 99`): the words of each secret
 * value, later words unless they read as options, and blobs. Used where two
 * lines that differ only outside their secret must stay apart, such as SARIF
 * fingerprints; `maskSecretText` is the fail-closed form.
 */
export const maskSecretWords = (text: string, context: SecretLineContext = {}): string =>
  eachLine(text, (line) => {
    const { spans, xmlOpener } = lineSecrets(line, context);
    return maskWordsOf(line, xmlOpener?.inherited ?? spans, undefined, deactivationMarkerAt(line, context), xmlOpener);
  });

/**
 * One line as the word projection masks it in each of `contexts` at once: every word that any of the
 * readings hides is hidden.
 * @internal
 */
export const maskSecretWordsIn = (line: string, contexts: readonly SecretLineContext[], nodePieces?: readonly ReadonlySet<string>[]): string => {
  let deactivation: DeactivationMarker | undefined;
  const spans = contexts.flatMap((context) => {
    deactivation ??= deactivationMarkerAt(line, context);
    const { spans, xmlOpener } = lineSecrets(line, context);
    // The indexed line already uses its node pieces, including its established fingerprint separators.
    return xmlOpener?.inherited ?? spans;
  });
  return maskWordsOf(line, spans, nodePieces, deactivation);
};

/**
 * True when `text` is one blob, whole (`$9$...`, `%^%#...`, `-AQ==...`, `0x...`): the config sanitiser
 * keeps the scheme of such a value whatever its span kind.
 * @internal
 */
export const isBlobText = (text: string): boolean => WHOLE_BLOBS.some((re) => re.test(text));
