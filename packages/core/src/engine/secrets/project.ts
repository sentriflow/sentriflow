// packages/core/src/engine/secrets/project.ts
//
// Projections: a line, words or parameters with their secret values replaced by the mask.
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
import { type Token, asciiLower, hasQuoteInWord } from './tokens';
import { BLOBS, BLOB_HINT, CHAR_CLASS, OPTION_WORD, PEM_ARMOR, PIECE_SPLIT, URL_PASSWORD, WHOLE_BLOBS, XML_SECRET } from './keywords';
import { type NodeLineContext, type SecretLineContext, type ValueStart, addPieces, byToken, findValues, isAmbiguousValue, isXmlSecret } from './spans';

/** Replaces a secret value in messages and node ids. */
export const SECRET_MASK = '****';

/** The earlier of two offsets, -1 standing for none. */
const earliest = (a: number, b: number): number => (a < 0 ? b : b < 0 ? a : Math.min(a, b));

/** Whether `line` holds a secret value, in either reading of a quote inside a word. */
export const hasValue = (line: string, context: NodeLineContext): boolean =>
  findValues(line, context, true).values.length > 0 || (hasQuoteInWord(line) && findValues(line, context, true, true).values.length > 0);

/**
 * Offset in `line` where its secret value starts (the value runs to the end
 * of the line), or -1 when the line holds no secret keyword.
 */
export const secretValueOffset = (line: string, context: SecretLineContext = {}): number => valueOffset(line, context);

/** Where masking to the end of `line` starts (`maskStart`): the earlier of the two readings of a quote inside a word. */
const valueOffset = (line: string, context: NodeLineContext): number => {
  const { tokens, values } = findValues(line, context, true);
  const at = maskStart(tokens, values);
  if (!hasQuoteInWord(line)) return at;
  const other = findValues(line, context, true, true);
  return earliest(at, maskStart(other.tokens, other.values));
};

/**
 * Where masking to the end of the line starts: the first value, or right after it when it is a default
 * community name (`snmp-server community public ****`); -1 when only punctuation (`{`, `;`) or nothing
 * follows a default name.
 */
const maskStart = (tokens: readonly Token[], values: readonly ValueStart[]): number => {
  const first = values[0];
  if (!first) return -1;
  if (!first.shown) return first.at;
  const rest = tokens.slice(first.token + 1);
  return rest.some((t) => t.word !== '') ? (rest[0]?.start ?? -1) : -1;
};

/** `text` with URL passwords masked. Done before anything else, which could cut a URL at its password. */
export const maskUrls = (text: string): string =>
  text.includes('://') ? text.replace(URL_PASSWORD, (_m, head: string) => `${head}${SECRET_MASK}@`) : text;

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

const maskLine = (text: string, context: NodeLineContext): string => {
  const line = maskUrls(text);
  const at = valueOffset(line, context);
  const kept = at < 0 ? line : `${line.slice(0, at)}${SECRET_MASK}`;
  return maskAnywhere(kept);
};

/** `line` as `maskSecretText` masks it, given where its secret value starts (`at`, in `line`). */
export const maskedFrom = (line: string, at: number, context: NodeLineContext): string => {
  if (line.includes('://')) return maskLines(line, context);
  return maskAnywhere(at < 0 ? line : `${line.slice(0, at)}${SECRET_MASK}`);
};

const eachLine = (text: string, mask: (line: string) => string): string =>
  text.includes('\n') ? text.split('\n').map(mask).join('\n') : mask(text);

/** Each line of `text` masked as `maskSecretText` masks it, also for a node's id (`NodeLineContext`). */
const maskLines = (text: string, context: NodeLineContext): string => eachLine(text, (line) => maskLine(line, context));

/**
 * `text` with every secret masked, fail closed: on each line, everything
 * from the value of the first secret keyword to the end of the line is one
 * mask (`username admin password 0 ****`, `snmp-server community ****`);
 * hashes, encrypted blobs, URL passwords and XML secret elements are masked
 * anywhere. Text without a secret is returned unchanged.
 */
export const maskSecretText = (text: string, context: SecretLineContext = {}): string => maskLines(text, context);

const shown = (param: string): string => (param === '' || /\s/.test(param) ? `"${param}"` : param);

/**
 * A command's `params` up to `from`, then one mask for `params[from]` to the
 * end: the masked form of a line whose secret value starts at `params[from]`.
 * A parameter that holds whitespace (a quoted value) is shown in quotes.
 */
export const maskSecretParams = (params: readonly string[], from: number): string =>
  [...params.slice(0, from).map(shown), SECRET_MASK].join(' ');

const isSeparatorAt = (text: string, i: number): boolean => {
  const code = text.charCodeAt(i);
  return code < 128 ? CHAR_CLASS[code] === 1 : /\s/.test(text[i] ?? '');
};

const isNameCharAt = (text: string, i: number): boolean => {
  const code = text.charCodeAt(i);
  return code < 128 && CHAR_CLASS[code] === 2;
};

/**
 * The secret words of a line, lower case: each piece of the first word of
 * every secret value on it, and the later words of a value unless they read
 * as options (every word when the quoting is ambiguous). `whole`: a line
 * with no secret keyword of its own is all secret (it sits below a bare
 * secret keyword, or was cut from a secret's line). Returns where the
 * line's first secret value starts, as `secretValueOffset` (-1 when none).
 */
export const secretPiecesOf = (line: string, context: NodeLineContext, whole: boolean, into: Set<string>): number => {
  if (line.includes('://')) {
    for (const m of line.matchAll(URL_PASSWORD)) addPieces(m[0].slice((m[1] ?? '').length, -1), into, true);
  }
  const at = readingPieces(line, context, whole, into, false);
  // a quote inside a word: also the reading where it opens a quoted string
  return hasQuoteInWord(line) ? earliest(at, readingPieces(line, context, whole, into, true)) : at;
};

/** `secretPiecesOf` in one reading of the line's quotes (`findValues`). */
const readingPieces = (line: string, context: NodeLineContext, whole: boolean, into: Set<string>, everyQuote: boolean): number => {
  const { tokens, values } = findValues(line, context, false, everyQuote);
  const firstValue = values[0];
  if (!firstValue) {
    if (whole) addPieces(line.replace(PEM_ARMOR, ' '), into, false);
    return -1;
  }
  const starts = byToken(values);
  const pem = line.includes('-----');
  const ambiguous = isAmbiguousValue(pem ? line.slice(firstValue.at).replace(PEM_ARMOR, ' ') : line.slice(firstValue.at));
  const setting = firstValue.setting;
  for (let i = firstValue.token; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) break;
    const value = starts.get(i);
    if (value?.shown) continue; // a default community name is the one word shown
    const text = line.slice(value ? value.at : token.start, token.end);
    const raw = pem ? text.replace(PEM_ARMOR, ' ') : text;
    if (value || ambiguous) {
      addPieces(raw, into, value !== undefined, value?.word === true);
      continue;
    }
    // `name=value` settings: the words after the value are other settings
    if (setting && raw.includes('=')) continue;
    const bare = raw.replace(/^["']|["';{]+$/g, '');
    if (!OPTION_WORD.test(bare)) addPieces(raw, into, false);
  }
  return maskStart(tokens, values);
};

/** A word that starts or ends with punctuation (`s3cret.`). */
const PUNCTUATION = /^[.:!?/]|[.:!?/]$/;

/**
 * `text` with every listed piece masked where it stands as a whole word
 * (between characters that separate words) or as a whole run of name
 * characters (`[a-z0-9_-]`). Linear in the text length.
 */
export const maskPieces = (text: string, pieces: ReadonlySet<string>): string => maskSpans(text, pieceSpans(text, pieces));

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

/** What `maskAnywhere` masks in `text`: each blob, with its storage word, and each secret XML element. */
const anywhereRanges = (text: string): Array<[number, number]> => {
  const out: Array<[number, number]> = [];
  if (BLOB_HINT.test(text)) for (const re of BLOBS) for (const m of text.matchAll(re)) out.push([m.index, m.index + m[0].length]);
  if (text.includes('</')) {
    for (const m of text.matchAll(XML_SECRET)) if (isXmlSecret(m[1] ?? '', m[3] ?? '')) out.push([m.index, m.index + m[0].length]);
  }
  return out;
};

/**
 * `maskPieces`, but a piece that stands inside a blob or a secret XML element is left to
 * `maskAnywhere`, which runs after: masking part of it first would break the pattern that masks it
 * whole (`<phash>a="b</phash>` would show `b`). The part of a piece outside one is still masked.
 */
const maskPiecesBeforeAnywhere = (text: string, pieces: ReadonlySet<string>): string => {
  const spans = pieceSpans(text, pieces);
  if (spans.length === 0) return text;
  const ranges = anywhereRanges(text);
  if (ranges.length === 0) return maskSpans(text, spans);
  const inRange = new Uint8Array(text.length);
  for (const [a, b] of ranges) inRange.fill(1, a, b);
  const kept: Array<[number, number]> = [];
  for (const [a, b] of spans) {
    // the parts of the span outside every range
    let from = -1;
    for (let i = a; i <= b; i++) {
      if (i < b && inRange[i] === 0) {
        if (from < 0) from = i;
      } else if (from >= 0) {
        kept.push([from, i]);
        from = -1;
      }
    }
  }
  return maskSpans(text, kept);
};

/** Where `maskPieces` masks `text`: ranges in order, not overlapping. */
const pieceSpans = (text: string, pieces: ReadonlySet<string>): Array<[number, number]> => {
  if (pieces.size === 0 || text === '') return [];
  const lower = asciiLower(text);
  const spans: Array<[number, number]> = [];
  let s = 0;
  while (s < lower.length) {
    while (s < lower.length && isSeparatorAt(lower, s)) s++;
    if (s >= lower.length) break;
    let e = s;
    let name = true;
    while (e < lower.length && !isSeparatorAt(lower, e)) {
      if (name && !isNameCharAt(lower, e)) name = false;
      e++;
    }
    const segment = lower.slice(s, e);
    if (pieces.has(segment)) {
      spans.push([s, e]);
      s = e;
      continue;
    }
    if (name) {
      // A word of name characters only: it is its own single run
      s = e;
      continue;
    }
    const trimmed = PUNCTUATION.test(segment) ? segment.replace(/^[.:!?/]+|[.:!?/]+$/g, '') : segment;
    if (trimmed !== segment && trimmed !== '' && pieces.has(trimmed)) {
      const at = s + segment.indexOf(trimmed);
      spans.push([at, at + trimmed.length]);
    } else {
      // Each part of a word of values joined with `|`, else the runs of name characters inside it
      // (`community s3cret.` -> `s3cret`)
      let p = s;
      while (p < e) {
        let end = p;
        while (end < e && lower.charCodeAt(end) !== 124) end++;
        if (end > p && end - p < e - s && pieces.has(lower.slice(p, end))) {
          spans.push([p, end]);
        } else {
          let r = p;
          while (r < end) {
            while (r < end && !isNameCharAt(lower, r)) r++;
            let q = r;
            while (q < end && isNameCharAt(lower, q)) q++;
            if (q > r && pieces.has(lower.slice(r, q))) spans.push([r, q]);
            r = q;
          }
        }
        p = end + 1;
      }
    }
    s = e;
  }
  return spans;
};

/** Whether the text inside a quoted string is made only of `pieces` (ignoring case). */
const isPiecesOnly = (text: string, pieces: ReadonlySet<string>): boolean => {
  const inner = asciiLower(text);
  const words = inner.split(PIECE_SPLIT).filter((w) => w !== '');
  return pieces.has(inner) || (words.length > 0 && words.every((w) => pieces.has(w)));
};

/**
 * `text` with the pieces inside its quoted strings masked: a quoted string
 * made only of `pieces` (ignoring case) is masked whole inside its quotes,
 * and in any other a piece is masked where it stands as a word. A quote
 * inside a word (`19"`, `l'admin`) can shift which quotes pair up, so the
 * strings are read every way at once, on the text as given: each one the
 * line lexer reads, and the text between each two neighbouring quotes of one
 * kind on one line. The quotes stay.
 */
export const maskQuotedPieces = (text: string, pieces: ReadonlySet<string>): string => {
  if (pieces.size === 0) return text;
  const masked = new Uint8Array(text.length);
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
  if (!any) return text;
  let out = '';
  let at = 0;
  for (let i = 0; i < text.length; i++) {
    if (masked[i] !== 1 || (i > 0 && masked[i - 1] === 1)) continue;
    let end = i;
    while (end < text.length && masked[end] === 1) end++;
    out += `${text.slice(at, i)}${SECRET_MASK}`;
    at = end;
  }
  return out + text.slice(at);
};

/**
 * `text` with the secret words of each of its lines masked and everything
 * else kept (`snmp-server community **** RO 99`): the first word of each
 * secret value, later words unless they read as options, and blobs. Used
 * where two lines that differ only outside their secret must stay apart,
 * such as SARIF fingerprints; `maskSecretText` is the fail-closed form.
 */
export const maskSecretWords = (text: string, context: SecretLineContext = {}): string =>
  eachLine(text, (line) => {
    const pieces = new Set<string>();
    secretPiecesOf(line, context, false, pieces);
    return maskAnywhere(maskPiecesBeforeAnywhere(maskUrls(line), pieces));
  });

/**
 * True when `text` is one blob, whole (`$9$...`, `%^%#...`, `-AQ==...`, `0x...`): the config sanitiser
 * keeps the scheme of such a value whatever its span kind.
 * @internal
 */
export const isBlobText = (text: string): boolean => WHOLE_BLOBS.some((re) => re.test(text));
