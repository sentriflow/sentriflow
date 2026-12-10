// Pass 1 of the config sanitiser: what each line holds. It reads
// every line once, in order, and records the ranges the block, secret, identity and free-text rules
// claim, the category each value has everywhere in the file, and the words that stand as
// configuration. Nothing is replaced here, and no pattern is built from the input.

import { MAX_LINE_LENGTH } from '../constants';
import { BOTH_READINGS, EVERY_QUOTE_READING, LEXER_READING, type ClassicSrosAuthSlot, type QuoteReading, type SecretLineContext, type SecretSpan, type SecretSpanKind, eosCustomPasswordKey, isXmlSecretName, patternSpans, secretSpans } from '../engine/secrets/spans';
import { type Token, hasQuoteInWord } from '../engine/secrets/tokens';
import { isSecretKeyword } from '../engine/secrets/keywords';
import { isBlobText } from '../engine/secrets/project';
import { PEM_BEGIN, PEM_END, armourEnd, isHexDump, isPemBody, openQuoteAt } from './blocks';
import { bannerText, closingQuoteAt, delimiterAt } from '../parser/freeText';
import { LineClaims } from './claims';
import type { Claim, How } from './claims';
import { KEPT_COMMENT, isDirectiveComment } from './comments';
import type { Span } from './found';
import { isBlankAt, openXmlText, tokenValue, withStorageWord, wordBefore, xmlNameBefore } from './line-text';
import { claimUrlCredentials, firstTokenOf } from './patterns';
import { isForeignPlaceholder, isKeptValue, isOwnValue } from './placeholders';
import { identityValues, isKeptCommunity, isOptionValue, notASecretSpans, type PolicySpan } from './statements';
import { NO_PARENTS } from './structure';
import type { BraceBannerLine, OpaqueLine, Structure, XmlCdataPart } from './structure';
import type { SanitizeCategory } from './types';

/** The category and the kind of replacement a collected value has everywhere in the file (D2.2). */
export interface Collected {
  category: SanitizeCategory;
  how: How;
}

export interface Analysis {
  /** Per line: the claims of rules 1 to 4, not overlapping. */
  claims: (readonly Claim[] | undefined)[];
  /** Lines longer than MAX_LINE_LENGTH: replaced without scanning. */
  long: ReadonlySet<number>;
  canon: ReadonlyMap<string, Collected>;
  /** Additional values from kept text, admitted after the rewriter knows the existing aliases. */
  keptCanon?: ReadonlyMap<string, Collected>;
  /** Words that stand as configuration: the first token of each statement and the word that names each value. */
  configWords: ReadonlySet<string>;
  deactivationEnd?: Structure['deactivationEnd'];
  /** The setting and opening quote of proved continued RouterOS credential operands. */
  routerOsPrefixes?: ReadonlyMap<number, Span>;
  xmlCdata?: Structure['xmlCdata'];
}

/** CDATA is character data. Its exterior syntax can be read without interpreting the payload as markup. */
const cdataView = (text: string, parts: readonly XmlCdataPart[]): string => {
  let at = 0;
  let view = '';
  for (const part of parts) {
    // Angles before the parser-proved end of this tag are inside its attribute quotes.
    const inside = part.kind === 'tag-attributes'
      ? text.slice(part.start, part.end).replace(/[<>]/g, ' ')
      : ' '.repeat(part.end - part.start);
    view += text.slice(at, part.start) + inside;
    at = part.end;
  }
  return view + text.slice(at);
};

/**
 * Comment leaders of the supported CLIs. A line that starts with one is a comment on every platform:
 * none of them writes a statement that way. A comment a platform marks without a leader (Junos
 * `inactive:`, SR OS `echo`) is read as a statement, so its secrets are found.
 */
const COMMENT_LEADERS: readonly string[] = ['!', '#', ';', '//', '/*'];
const JUNOS_KEY_COMMENT = /^[ \t]*\/\*[ \t]*(?=(?:ike-key|community-name)[ \t])/i;
const isComment = (text: string): boolean => {
  const trimmed = text.trimStart();
  return COMMENT_LEADERS.some((leader) => trimmed.startsWith(leader));
};

/**
 * `/* note *` `/ statement`: the offset after the close of a block comment that opens the line, when
 * a statement follows it there; -1 otherwise (a `;` and blanks after the close are no statement).
 */
const inlineCommentEnd = (text: string): number => {
  let i = 0;
  while (i < text.length && isBlankAt(text, i)) i++;
  if (!text.startsWith('/*', i)) return -1;
  const close = text.indexOf('*/', i + 2);
  if (close < 0) return -1;
  for (let k = close + 2; k < text.length; k++) if (text[k] !== ';' && !isBlankAt(text, k)) return close + 2;
  return -1;
};

const PANOS_PASSWORD_PATH = ['set', 'mgt-config', 'users', '', 'password'];

/** The raw operand positions of the exact management-user password command. */
const panosUserOperands = (tail: string): { account: Token; password: Token } | undefined => {
  const tokens = LEXER_READING.words(tail);
  const account = tokens[3];
  const password = tokens[5];
  if (tokens.length !== 6 || !account?.word || !password || PANOS_PASSWORD_PATH.some((word, i) => {
    const token = tokens[i];
    return word !== '' && (!token || tail.slice(token.start, token.end).toLowerCase() !== word);
  })) return undefined;
  return { account, password };
};

const closedQuote = (text: string, token: Token): boolean => {
  const quote = text[token.start];
  return token.quoted && quote !== undefined && delimiterAt(text, quote, token.start + 1) === token.end - 1;
};

/** Whether the row can be read as CLI without taking away a boundary that could belong to XML. */
const panosSetLine = (tail: string): boolean => {
  // An attribute can continue a tag on the next line as `set = "value"`.
  if (!/^set[ \t]+[^=\s]/i.test(tail)) return false;
  const first = tail.indexOf('<');
  if (first < 0 && !tail.includes('"') && !tail.includes("'")) return true;
  const operands = panosUserOperands(tail);
  if (!operands) return first < 0;
  const { account, password } = operands;
  const quotedPassword = closedQuote(tail, password);
  // The ordinary reader keeps an unclosed quote when it replaces the value. Reject the same
  // boundary even if replay no longer contains an angle.
  if (password.quoted && !quotedPassword) return false;
  if (first < 0) return true;

  const quotedAccount = closedQuote(tail, account);
  const passwordEnd = password.end - (quotedPassword ? 1 : 0);
  for (let angle = first; angle >= 0; angle = tail.indexOf('<', angle + 1)) {
    if (quotedAccount && angle > account.start && angle < account.end - 1) continue;
    if (angle <= password.start || angle >= passwordEnd) return false;
    // A bare angle must introduce an incomplete name at the end of the operand.
    if (!quotedPassword && !/^[a-z][a-z0-9_.:-]*$/i.test(tail.slice(angle + 1, passwordEnd))) return false;
  }
  return true;
};

/** Raw command starts after closed leading comments in a source consisting of comments and CLI set lines. */
const panosSetTails = (texts: readonly string[]): ReadonlyMap<number, number> | undefined => {
  const tails = new Map<number, number>();
  let inComment = false;
  for (const [line, text] of texts.entries()) {
    let at = 0;
    let closed = false;
    while (at < text.length) {
      if (inComment) {
        const close = text.indexOf('--', at);
        if (close < 0) break;
        if (!text.startsWith('-->', close)) return undefined;
        inComment = false;
        closed = true;
        at = close + 3;
      } else if (isBlankAt(text, at)) at++;
      else if (text.startsWith('<!--', at)) {
        inComment = true;
        at += 4;
      } else {
        if (!panosSetLine(text.slice(at))) return undefined;
        if (closed) tails.set(line, at);
        break;
      }
    }
  }
  return inComment ? undefined : tails;
};

/** A cheap test before `bannerText` splits the line (not every banner form names `banner`). */
const BANNER_HINT = /banner|-login|message|announcement|buffer|header|motd/i;
/** `ntp` as a word: `ntp server A key 1` names a key, it does not hold one. */
const NTP_WORD = /(?:^|\s)ntp(?:\s|$)/i;

/** Words that start a line in set form. */
const SET_WORDS: ReadonlySet<string> = new Set(['set', 'delete', 'activate', 'deactivate']);

const SECRET_CATEGORIES: readonly SanitizeCategory[] = ['secret', 'snmp-community'];

/** The Junos marker `## SECRET-DATA` is never a value, whatever stands before it. */
const isSecretDataMarker = (value: string): boolean => value === '##' || value.toUpperCase() === 'SECRET-DATA';

const NO_POLICY: readonly PolicySpan[] = [];
const SNMP_TEXT: SecretLineContext = { snmp: true };

/** A set statement may give two ranges. Keep distinct longer lists apart without scanning them. */
export const samePolicy = (a: readonly PolicySpan[], b: readonly PolicySpan[]): boolean => {
  if (a === b) return true;
  if (a.length !== b.length || a.length > 2) return false;
  for (let i = 0; i < a.length; i++) {
    const left = a[i];
    const right = b[i];
    if (!left || !right || left.start !== right.start || left.end !== right.end || left.routing !== right.routing) return false;
  }
  return true;
};

/** One to `max` digits. */
const isNumberUpTo = (value: string, max: number): boolean => {
  if (value.length > max) return false;
  for (let i = 0; i < value.length; i++) if (value.charCodeAt(i) < 48 || value.charCodeAt(i) > 57) return false;
  return value !== '';
};

/** One to three digits. */
const isSmallNumber = (value: string): boolean => isNumberUpTo(value, 3);

/** Digits of an NTP key number: IOS allows up to 4294967295, NX-OS up to 65535. */
const NTP_KEY_DIGITS = 10;

/**
 * The value at `start` follows the word `key` on an NTP line (`ntp server A key 12345`): it names
 * a key by number, it does not hold one, however many digits it has. Never `key=<value>`.
 */
const isNtpKeyNumber = (text: string, start: number): boolean => {
  const [from, to] = wordBefore(text, start);
  return text[to] !== '=' && text.slice(from, to).toLowerCase() === 'key' && NTP_WORD.test(text);
};

/** A word after offset `from` is a placeholder already: the line was sanitised before. */
const hasKeptWordAfter = (text: string, from: number): boolean => {
  let start = -1;
  for (let i = from; i <= text.length; i++) {
    if (i < text.length && !isBlankAt(text, i)) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      const value = tokenValue(text, start, i);
      if (value && isKeptValue(text.slice(value[0], value[1]))) return true;
      start = -1;
    }
  }
  return false;
};

/** The number of `"` in `text` that no backslash escapes. */
const quotesIn = (text: string): number => {
  let n = 0;
  for (let at = closingQuoteAt(text, 0); at >= 0; at = closingQuoteAt(text, at + 1)) n++;
  return n;
};

/** A value left open at the end of a line. */
interface OpenValue {
  /** What closes it: `"` or a closing tag. */
  close: string;
  /** It is a secret: its keyword said so. */
  secret: boolean;
  /** The statement before the value (`add ` of `add comment="...`): what follows the close continues it. */
  head: string;
  /** The exact terminal quote of a positively bounded VyOS banner in default mode. */
  braceTail?: { line: number; at: number };
  parents: readonly string[];
  snmp: boolean;
}

/**
 * The claims two readings of one line make, joined: every range either claims is claimed. A claim of the
 * second reading that meets none of the first's is added. One that meets some of them replaces them, as
 * one claim over all of their ranges and its own, with its category (as plain text when the range is more
 * than its own), or as a secret when any claim it takes in is one: the line is replaced as the second
 * reading would replace it, so the gaps between the first reading's claims are not filled with claims of
 * their own and the output keeps one placeholder per value. Used for a quote inside a word (`l'admin`),
 * read both as a character and as the start of a quoted string, so the sanitiser never replaces less than
 * either reading would.
 */
const joinAnalyses = (text: string, list: readonly Claim[] | undefined, other: readonly Claim[] | undefined): readonly Claim[] | undefined => {
  if (!other || other.length === 0) return list;
  let joined: Claim[] = [...(list ?? [])];
  for (const c of other) {
    // the claims it meets: claims of one line never overlap, so these and its own range make one range
    const met = joined.filter((d) => d.start < c.end && c.start < d.end);
    let start = c.start;
    let end = c.end;
    for (const d of met) {
      start = Math.min(start, d.start);
      end = Math.max(end, d.end);
    }
    joined = joined.filter((d) => !met.includes(d));
    const whole = start === c.start && end === c.end;
    // a range that holds a secret claim of either reading is a secret, replaced as plain text. When one
    // non-secret claim takes in two secrets of different categories, the leftmost secret names the range;
    // otherwise the claim joined last does
    const secret = SECRET_CATEGORIES.includes(c.category) ? undefined : met.find((d) => SECRET_CATEGORIES.includes(d.category));
    if (secret) joined.push({ start, end, category: secret.category, how: 'plain' });
    else {
      // Only coverage added by the kept-text reader alone can use its own replacement.
      const kept = c.how === 'kept-plain' && met.every((d) => d.how === 'kept-plain');
      const how = kept || ((met.length === 0 || whole) && c.how !== 'kept-plain') ? c.how : 'plain';
      joined.push({ start, end, category: c.category, how });
    }
  }
  return new LineClaims(text, joined.sort((a, b) => a.start - b.start)).list;
};

/** Told each text a reader is about to split into words, or to look for secrets in, in the context it is read in. */
type Told = (text: string, context?: SecretLineContext) => void;

const ROUTEROS_USER_ADD = /^\/user[ \t]+add[ \t]/;
const ROUTEROS_COMMENT = 'comment="';
const ROUTEROS_XAUTH = 'xauth-password="';

/** Each pair of backslashes represents a literal backslash before the physical line break. */
const routerOsLineJoin = (text: string): boolean => {
  let at = text.length;
  while (at > 0 && text[at - 1] === '\\') at--;
  return (text.length - at) % 2 === 1;
};

interface RouterOsReplacement extends Span {
  /** Where the replacement starts if its preceding setting syntax is proved. */
  body: number;
  /** Coverage the previous reader must already provide, excluding a proved stray closing quote. */
  coveredEnd: number;
}

/** A complete operand may have several old claims, each of which keeps its original canonical value. */
const replaceRouterOsOperand = (line: LineClaims, range: RouterOsReplacement): LineClaims => {
  const other: Claim[] = [];
  let covered = 0;
  for (const claim of line.list) {
    if (claim.end <= range.start || claim.start >= range.end) other.push(claim);
    else {
      if (claim.start < range.start || claim.end > range.end) return line;
      if (range.body === range.start && claim.start === range.start && claim.end === range.end) return line;
      covered += Math.min(claim.end, range.coveredEnd) - Math.min(claim.start, range.coveredEnd);
    }
  }
  if (covered !== range.coveredEnd - range.start) return line;
  const adjusted = new LineClaims(line.text, other);
  adjusted.add(range.body, range.end, 'secret', 'plain');
  return adjusted;
};

export class Analyser {
  readonly #claims: (readonly Claim[] | undefined)[] = [];
  readonly #long = new Set<number>();
  readonly #canon = new Map<string, Collected>();
  /** Values found only by the additional kept-text reads. */
  #keptCanon?: Map<string, Collected>;
  readonly #configWords = new Set<string>();
  readonly #texts: readonly string[];
  readonly #structure: Structure;
  /** The platform whose identity rows apply; undefined applies every platform's rows. */
  readonly #vendorId: string | undefined;
  readonly #keepText: boolean;
  /** Quoted values may run over several lines on this platform. */
  readonly #quotesRunOn: boolean;
  /** The last line that holds a `"`: an open quote after it closes nowhere. */
  readonly #lastQuoteLine: number;
  /** The last line that holds `*` `/`: a block comment opened after it closes nowhere. */
  readonly #lastCommentClose: number;

  #pem = false;
  #blockComment = false;
  #open: OpenValue | undefined;
  /** The value of the line before continues on this one (RouterOS `key=\`): its category. */
  #carry: SanitizeCategory | undefined;
  /** Ranges of the statement being read where a value the tables find is a policy word (`notASecretSpans`). */
  #policy: readonly PolicySpan[] = NO_POLICY;
  /** The line just analysed is a statement of its own, not a comment or the body of a block. */
  #statementLine = false;
  /** The line being analysed sits inside a section (`SecretLineContext.nested`). */
  #nested = false;
  /** The statement the text being read takes up, begun on a line before (`SecretLineContext.continues`); '' when none. */
  #continuing = '';
  /** Spans of the index's reading that the statement being read claims after its other values (`#secrets`). */
  #later: SecretSpan[] = [];
  /** How many claims of the statement just read are its own readers', before the index's spans (`#later`). */
  #own = 0;
  /**
   * Where the value an earlier line left open, or continued onto this one (`key=\`), ends on the line being
   * read: a claim before it is that value's, not one the statement's own readers found.
   */
  #closes = 0;
  #routerOsReplacement: RouterOsReplacement | undefined;
  #routerOsPrefixes?: Map<number, Span>;
  /** Secret values of the line being analysed that no claim of their own holds (`#heldIn`). */
  readonly #held: Array<{ value: string; category: SanitizeCategory }> = [];
  /** Kept text on this line to read after establishing its configuration words. */
  readonly #keptQuotes: Array<Span & { context?: SecretLineContext }> = [];
  /** The enclosing statements of the statement being read (`Structure.parents`). */
  #parents: readonly string[] = NO_PARENTS;
  /**
   * Splits a line into words: one reading of a quote inside a word (`QuoteReading`). The words of an
   * enclosing statement are kept, so a section's name is split once and not again for every line below it.
   */
  readonly #words: QuoteReading['words'];
  /** The secret spans of a line in the same reading. */
  readonly #spans: QuoteReading['spans'];

  private constructor(
    texts: readonly string[],
    structure: Structure,
    vendorId: string | undefined,
    quotesRunOn: boolean,
    keepText: boolean,
    reading: QuoteReading,
    told?: Told
  ) {
    const above = new Map<string, Token[]>();
    this.#words = (line) => {
      told?.(line);
      if (!this.#parents.includes(line)) return reading.words(line);
      let tokens = above.get(line);
      if (!tokens) above.set(line, (tokens = reading.words(line)));
      return tokens;
    };
    this.#spans = (line, context) => {
      told?.((context?.continues ?? '') + line, context);
      return reading.spans(line, context);
    };
    this.#texts = texts;
    this.#structure = structure;
    this.#vendorId = vendorId;
    this.#keepText = keepText;
    this.#quotesRunOn = quotesRunOn;
    const lastWith = (mark: string): number => {
      let last = texts.length - 1;
      while (last >= 0 && !(texts[last] ?? '').includes(mark)) last--;
      return last;
    };
    this.#lastQuoteLine = lastWith('"');
    this.#lastCommentClose = lastWith('*/');
  }

  /**
   * Pass 1 over `texts`. A file with a quote inside a word (`l'admin`) is read in two readings, the quote
   * as a character of its word and as the start of a quoted string, and their claims are joined line by
   * line (`joinAnalyses`); a value collected by either is collected, and a word is a configuration word only
   * when both say so. The second reading reads a line itself only where it can read it otherwise: where the
   * first was given a text that the two split into different words, and from there on for as long as the
   * two stand differently between lines (a value one of them left open, a comment, a continued line). On
   * every other line it would do as the first did, step for step, so the first's claims and words stand for
   * both (joined with themselves they are the same claims) and the second stands where the first does.
   */
  static read(texts: readonly string[], structure: Structure, vendorId: string | undefined, quotesRunOn: boolean, keepText: boolean): Analysis {
    const reader = (reading: QuoteReading, told?: Told): Analyser => new Analyser(texts, structure, vendorId, quotesRunOn, keepText, reading, told);
    const panosTails = structure.xml && vendorId === 'paloalto-panos' ? panosSetTails(texts) : undefined;
    const classicAuthAt = vendorId === 'nokia-sros' ? structure.classicSrosAuth : undefined;
    const two = texts.some(hasQuoteInWord);
    // the line being read gave the first reading a text that the second may split otherwise: one with a quote
    // inside a word, or a line of markup (it is also read with its markup blanked out, which moves its quotes)
    let differs = false;
    // the readings stand differently between lines: the second reads every line until they stand alike again
    let apart = false;
    const first = two
      ? reader(LEXER_READING, (text, context) => {
          differs ||= context?.markup || hasQuoteInWord(text);
        })
      : reader(BOTH_READINGS);
    const second = two ? reader(EVERY_QUOTE_READING) : first;
    const joined = first.#claims;
    const words = first.#configWords;
    const others = second.#configWords;
    // A configuration word of a line that the second reading does not read is one in both readings. The first
    // word of a line is given before all of the line is read: when the line differs only after it, the second
    // reading gives the same first word itself.
    const word = (found: string): void => {
      words.add(found);
      if (two && !apart && !differs) others.add(found);
    };
    const other = (found: string): void => {
      others.add(found);
    };
    for (let i = 0; i < texts.length; i++) {
      differs = false;
      const tail = panosTails?.get(i);
      const auth = classicAuthAt?.(i);
      const ordinary = (tail !== undefined || auth !== undefined) && !first.#insideValue() && (!two || !second.#insideValue());
      const panosTail = ordinary ? tail : undefined;
      const classicAuth = ordinary ? auth : undefined;
      first.#read(i, word, panosTail, classicAuth);
      if (!two) continue;
      if (apart || differs) {
        second.#read(i, other, panosTail, classicAuth);
        apart = !second.#follows(first);
        const text = texts[i] ?? '';
        joined[i] = joinAnalyses(text, joined[i], second.#claims[i]);
        const prefix = first.#routerOsPrefixes?.get(i);
        const otherPrefix = second.#routerOsPrefixes?.get(i);
        if (prefix && (otherPrefix?.start !== prefix.start || otherPrefix.end !== prefix.end)) first.#routerOsPrefixes?.delete(i);
      } else second.#follow(first);
    }
    const canon = first.#canon;
    for (const [value, known] of second.#canon) if (!canon.has(value)) canon.set(value, known);
    const keptCanon = first.#keptCanon ?? second.#keptCanon;
    if (keptCanon && second.#keptCanon && keptCanon !== second.#keptCanon) {
      for (const [value, known] of second.#keptCanon) if (!keptCanon.has(value)) keptCanon.set(value, known);
    }
    for (const found of words) if (!others.has(found)) words.delete(found);
    return {
      claims: joined, long: first.#long, canon, keptCanon, configWords: words,
      deactivationEnd: structure.deactivationEnd, xmlCdata: structure.xmlCdata, routerOsPrefixes: first.#routerOsPrefixes,
    };
  }

  /**
   * Reads line `i`: its claims, the values it collects, and the words that stand as configuration on it,
   * each given to `word`. The lines are read in order.
   */
  #read(i: number, word: (text: string) => void, panosTail?: number, classicAuth?: ClassicSrosAuthSlot): void {
    const text = this.#texts[i] ?? '';
    if (text === '') return;
    const directiveEnd = this.#structure.deactivationEnd?.(i);
    if (text.length > MAX_LINE_LENGTH) {
      // Too long to read: replace the whole body after any proved directive and its separator.
      this.#long.add(i);
      const whole = new LineClaims(text);
      whole.add(directiveEnd ?? 0, text.length, 'token', 'plain');
      this.#claims[i] = whole.list;
      return;
    }
    this.#statementLine = false;
    const cdata = this.#structure.xmlCdata?.get(i);
    const visible = cdata ? cdataView(text, cdata) : text;
    if (cdata) this.#collectCdata(i, text, cdata, word);
    let line = this.#analyse(i, visible, directiveEnd, classicAuth, cdata);
    if (cdata) line = new LineClaims(text, line.list);
    this.#rememberHeld();
    // only a statement makes a word a configuration word: a banner line or a comment does not
    const statement = this.#statementLine;
    // A deactivation marker is syntax at its source range only. The same spelling can be a value elsewhere.
    if (statement && directiveEnd === undefined) {
      const first = firstTokenOf(visible);
      word(first);
      // in set form every line starts alike: the top of the path is the configuration word
      if (SET_WORDS.has(first)) word(this.#words(text)[1]?.word ?? first);
      // FortiOS `config firewall policy`: every word of the path is a keyword, none a name
      else if (first === 'config') for (const token of this.#words(text)) word(text.slice(token.start, token.end));
    }
    let eosCustomOptions: Set<number> | undefined;
    for (const claim of line.list) {
      if (!this.#rememberClaim(text, claim) || !statement) continue;
      // the word that names the value is configuration, unless it is a value itself
      const [from, to] = wordBefore(text, claim.start);
      if (to <= from || !line.free(from, to)) continue;
      const preceding = text.slice(from, to);
      if (preceding.toLowerCase() === 'custom') {
        // The added EOS claim must not block propagation of a previously collected value spelled custom.
        if (!eosCustomOptions) {
          eosCustomOptions = new Set();
          const tokens = this.#words(text);
          for (let i = 3; i + 1 < tokens.length; i++) {
            const option = tokens[i];
            if (option?.word === 'custom' && eosCustomPasswordKey(tokens, i - 3)) eosCustomOptions.add(option.start);
          }
        }
        if (eosCustomOptions.has(from)) continue;
      }
      word(preceding);
    }
    if (panosTail !== undefined) line = this.#panosPassword(line, panosTail);
    if (this.#keptQuotes.length) {
      // A value in prose is still secret, and its preceding word is never configuration syntax.
      const first = line.list.length;
      const policy = this.#policy;
      for (const { start, end, context } of this.#keptQuotes.splice(0)) this.#freeText(line, text, end, start, false, context);
      this.#policy = policy;
      this.#rememberAdditionalText(text, line.list, first);
    }
    if (cdata) for (const part of cdata) {
      if (part.kind === 'payload') line.add(part.start, part.end, 'secret', 'kept-plain');
    }
    const routerOs = this.#routerOsReplacement;
    if (routerOs) {
      const adjusted = replaceRouterOsOperand(line, routerOs);
      // Preserve the ordinary canonical entries above, including real URL components.
      if (adjusted !== line && routerOs.body > routerOs.start) {
        (this.#routerOsPrefixes ??= new Map()).set(i, { start: routerOs.start, end: routerOs.body });
      }
      line = adjusted;
    }
    if (line.list.length > 0) this.#claims[i] = line.list;
  }

  /** Retains the ordinary aliases of complete claims inside the proved payload. */
  #collectCdata(i: number, text: string, parts: readonly XmlCdataPart[], word: (text: string) => void): void {
    if (!parts.some((part) => part.kind === 'payload')) return;
    const claims = new LineClaims(text);
    const scope = this.#structure.context(i);
    const comment = isComment(text);
    const kept = this.#keptQuotes.length;
    this.#closes = 0;
    this.#nested = scope.nested === true;
    this.#statement(claims, text, this.#structure.parents.get(i) ?? NO_PARENTS, scope.snmp === true, scope.whole === true, comment);
    this.#keptQuotes.length = kept;
    this.#rememberHeld();
    if (!comment && parts.some((part) => part.kind === 'payload' && part.start === 0)) word(firstTokenOf(text));
    for (const claim of claims.list) {
      if (parts.some((part) => part.kind === 'payload' && part.start <= claim.start && claim.end <= part.end)) {
        this.#rememberClaim(text, claim);
      }
    }
  }

  /** A command-shaped tail inside an earlier value or body has no statement boundary of its own. */
  #insideValue(): boolean {
    return this.#open !== undefined || this.#carry !== undefined || this.#pem || this.#blockComment;
  }

  /** Adds the missing ordinary credential without rereading the comment or claiming other fields. */
  #panosPassword(line: LineClaims, at: number): LineClaims {
    const tail = line.text.slice(at);
    const value = panosUserOperands(tail)?.password;
    if (!value || (value.quoted && !closedQuote(tail, value))) return line;
    const range = tokenValue(tail, value.start, value.end);
    if (!range) return line;
    const span = secretSpans(tail).find(({ start, end }) => start === range[0] && end === range[1]);
    if (!span) return line;

    const start = at + span.start;
    const end = at + span.end;
    let combined = line;
    if (!line.free(start, end)) {
      // The ordinary claims have already collected their values. The output needs one claim for the whole
      // operand, while an existing whole claim or a claim that crosses its boundary keeps precedence.
      const other: Claim[] = [];
      for (const claim of line.list) {
        if (claim.end <= start || claim.start >= end) other.push(claim);
        else if (claim.start < start || claim.end > end || (claim.start === start && claim.end === end)) return line;
      }
      combined = new LineClaims(line.text, other);
    }
    const first = combined.list.length;
    const held = this.#held.length;
    this.#secret(combined, line.text, start, end, span.kind, false);
    this.#rememberAdditionalText(line.text, combined.list, first, held);
    return combined.list.length > first ? combined : line;
  }

  /** A value inside a larger claim is still replaced wherever else it stands. */
  #rememberHeld(canon = this.#canon, from = 0): void {
    for (const { value, category } of this.#held.splice(from)) {
      if (!canon.has(value)) canon.set(value, { category, how: 'plain' });
    }
  }

  /** New text findings have their own coverage and inherit any established canonical spelling. */
  #rememberAdditionalText(text: string, claims: readonly Claim[], first: number, heldFrom = 0): void {
    if (this.#held.length <= heldFrom && claims.length <= first) return;
    const canon = this.#keptCanon ??= new Map();
    this.#rememberHeld(canon, heldFrom);
    for (let i = first; i < claims.length; i++) {
      const claim = claims[i];
      if (claim && this.#rememberClaim(text, claim, canon) && claim.how === 'plain') claim.how = 'kept-plain';
    }
  }

  #rememberClaim(text: string, claim: Claim, canon = this.#canon): boolean {
    if (claim.how !== 'domain' && (claim.how !== 'plain' || claim.category === 'text')) return false;
    const value = text.slice(claim.start, claim.end);
    if (!canon.has(value) && !isKeptValue(value)) canon.set(value, { category: claim.category, how: claim.how });
    return true;
  }

  /**
   * Stands between lines where `other` does: the next line is then read as `other` reads it, in this
   * reader's own reading of its quotes. What one line leaves for the lines after it is copied: the armour,
   * comment or value left open, the value continued, and what a statement tail on a free-text line still
   * reads of the statement before it (its section and its policy ranges).
   */
  #follow(other: Analyser): void {
    this.#pem = other.#pem;
    this.#blockComment = other.#blockComment;
    this.#open = other.#open;
    this.#carry = other.#carry;
    this.#nested = other.#nested;
    this.#policy = other.#policy;
  }

  /**
   * Whether this reader, after reading the line `other` has just read, stands where `other` does. Only what
   * comes from the words of a line can differ then: whether a value left open is a secret, a value that
   * continues on the next line, and the policy ranges. The armour, the comment and the section come from
   * the characters of the lines and the document alone, so two readers of the same lines agree on them. An
   * open value must be the same object: readers that each opened a value stand apart until it closes.
   * Short policy lists can agree by their ordered ranges even when each reader built its own.
   */
  #follows(other: Analyser): boolean {
    return this.#open === other.#open && this.#carry === other.#carry && samePolicy(this.#policy, other.#policy);
  }

  #analyse(i: number, text: string, directiveEnd?: number, classicAuth?: ClassicSrosAuthSlot, cdata?: readonly XmlCdataPart[]): LineClaims {
    const claims = new LineClaims(text);
    if (directiveEnd !== undefined) claims.protect(0, directiveEnd);
    if (cdata) for (const part of cdata) if (part.kind !== 'tag-attributes') claims.protect(part.start, part.end);
    const xmlBanners = this.#structure.xmlBanners?.get(i);
    this.#closes = 0;
    this.#routerOsReplacement = undefined;
    if (this.#carry) {
      // the first word continues the value of the line before
      let start = 0;
      while (start < text.length && isBlankAt(text, start)) start++;
      let end = start;
      while (end < text.length && !isBlankAt(text, end)) end++;
      const value = tokenValue(text, start, end);
      if (value) {
        claims.add(value[0], value[1], this.#carry, 'plain');
        this.#closes = value[1];
      }
      this.#carry = undefined;
    }

    // Rule 1: PEM armour. The armour lines stay; every line between them is generated.
    let to = text.length;
    if (this.#pem) {
      const end = text.indexOf(PEM_END);
      if (end >= 0) {
        claims.add(0, end, 'secret', 'base64');
        this.#pem = false;
        if (this.#open && this.#closeOf(this.#open.close, text, armourEnd(text, end, PEM_END)) >= 0) this.#open = undefined;
        return claims;
      }
      if (isPemBody(text)) {
        claims.add(0, text.length, 'secret', 'base64');
        return claims;
      }
      this.#pem = false; // no END line: the block ends at the first line that cannot be its body
    }
    const begin = text.indexOf(PEM_BEGIN);
    if (begin >= 0) {
      const body = armourEnd(text, begin, PEM_BEGIN);
      const end = text.indexOf(PEM_END, body);
      claims.add(body, end < 0 ? text.length : end, 'secret', 'base64');
      this.#pem = end < 0;
      to = begin; // the statement is what stands before the armour
    }

    // Rules 1 and 4: lines inside the parser's free-text blocks
    const opaque = this.#structure.opaque.get(i);
    if (opaque) {
      if (opaque.kind === 'hex') claims.add(0, to, 'secret', 'hex');
      else if (opaque.kind === 'text') {
        const until = opaque.until === undefined ? -1 : delimiterAt(text, opaque.until, 0);
        this.#freeText(claims, text, opaque.whole ? to : Math.max(this.#textEnd(until, to), this.#ownTextEnd(opaque, text, to)));
        // what follows the delimiter that ends the text is a statement, read as any statement line
        // (a `^C` delimiter may stand as a raw Ctrl-C, one character)
        if (opaque.until && until >= 0 && until < to) {
          const after = until + (text.startsWith(opaque.until, until) ? opaque.until.length : 1);
          this.#statementTail(claims, '', after, this.#structure.parents.get(i) ?? NO_PARENTS, this.#structure.context(i).snmp === true, xmlBanners);
        }
      }
      return claims;
    }
    if (this.#blockComment) {
      const close = text.indexOf('*/');
      this.#freeText(claims, text, close < 0 ? to : Math.min(close, to));
      if (close >= 0) {
        this.#blockComment = false;
        // what follows the close is a statement
        this.#statementTail(claims, '', close + 2, this.#structure.parents.get(i) ?? NO_PARENTS, this.#structure.context(i).snmp === true, xmlBanners);
      }
      return claims;
    }
    const head = to < text.length ? text.slice(0, to) : text;
    const parents = this.#structure.parents.get(i) ?? NO_PARENTS;
    const scope = this.#structure.context(i);
    const whole = !cdata && scope.whole === true;
    this.#nested = scope.nested === true;
    if (this.#open && this.#inOpenValue(claims, this.#open, head, parents, scope.snmp === true, xmlBanners, i)) {
      // a line the index reads as all part of a secret value gives up every word, also after the value's
      // close: each word no claim has touched that holds a letter or a digit (the close and a `;` stay)
      for (const token of whole ? this.#words(head) : []) {
        const value = tokenValue(head, token.start, token.end);
        if (!value || claims.list.some((c) => c.start < token.end && token.start < c.end) || !/[\p{L}\p{N}]/u.test(head.slice(value[0], value[1]))) continue;
        this.#secret(claims, head, value[0], value[1], 'value', false);
      }
      return claims;
    }
    if (isHexDump(text)) {
      claims.add(0, text.length, 'secret', 'hex');
      return claims;
    }

    const comment = isComment(head);
    const tail = comment ? inlineCommentEnd(head) : -1;
    if (tail >= 0) {
      // the comment ends at its close; what follows it on the line is a statement and is read as one
      const note = new LineClaims(head.slice(0, tail));
      this.#statement(note, note.text, parents, scope.snmp === true, false, true, '', xmlBanners);
      for (const c of note.list) claims.add(c.start, c.end, c.category, c.how);
      this.#statementTail(claims, '', tail, parents, scope.snmp === true, xmlBanners);
      this.#statementLine = true;
      return claims;
    }
    // A standalone backslash between RouterOS settings wraps the statement. A backslash attached
    // to a value can split the secret itself, so keep the whole-line reading in that case.
    const previous = this.#texts[i - 1] ?? '';
    const wrapped = scope.whole && this.#vendorId === 'mikrotik-routeros' && /[ \t]\\$/.test(previous) && openQuoteAt(previous) < 0 && /^\s*[a-z][\w-]*=/i.test(head);
    const brace = this.#structure.braceBanners?.get(i);
    this.#statement(claims, head, parents, scope.snmp === true, whole && !wrapped, comment, '', xmlBanners, 0, brace?.ambiguous ? undefined : brace);
    if (!comment && !scope.whole && classicAuth?.source === head) {
      const { start, end } = classicAuth;
      // The raw slot is a credential even when the value spells a keyword or a key number.
      // Inherited claims keep precedence, including structured values on either side.
      if (claims.free(start, end) && !isOwnValue(head.slice(start, end))) {
        const first = claims.list.length;
        claims.add(start, end, 'secret', 'plain');
        this.#rememberAdditionalText(head, claims.list, first, this.#held.length);
      }
    }
    if (comment) {
      if (head.trimStart().startsWith('/*') && !head.includes('*/') && this.#lastCommentClose > i) {
        this.#blockComment = true;
        if (this.#keepText && to === text.length && (this.#vendorId === 'juniper-junos' || this.#vendorId === undefined)) {
          this.#blockCommentCredential(claims, head);
        }
      }
      return claims;
    }
    this.#statementLine = true;
    if (to === text.length) {
      this.#opens(i, text, claims, parents, scope.snmp === true);
      if (!this.#open) this.#continues(claims, text, scope.snmp === true);
      if (whole && !wrapped && directiveEnd === undefined && (this.#vendorId === undefined || this.#vendorId === 'mikrotik-routeros') &&
          previous.endsWith('\\') && ROUTEROS_USER_ADD.test(previous)) {
        this.#routerOsReplacement = this.#routerOsOperand(i, text, previous);
      }
    }
    return claims;
  }

  /** The raw setting on a continued RouterOS user command whose prior coverage can be kept in one claim. */
  #routerOsOperand(i: number, text: string, previous: string): RouterOsReplacement | undefined {
    if ((!text.includes(ROUTEROS_COMMENT) && !text.includes(ROUTEROS_XAUTH)) || !routerOsLineJoin(previous)) return;
    const words = this.#words(text);
    const first = words[0];
    if (!first) return;
    const wrapped = this.#closes === 0;
    const comment = wrapped ? first : words[1];
    if (comment && text.startsWith(ROUTEROS_COMMENT, comment.start)) {
      const body = comment.start + ROUTEROS_COMMENT.length;
      const close = closingQuoteAt(text, body);
      if (close > body && close + 1 === comment.end) {
        if (wrapped && this.#vendorId === undefined && /[ \t]\\$/.test(previous) && openQuoteAt(previous) < 0 &&
            words.length === 3 && words[1]?.word.startsWith('xauth-password=') && words[2]?.word === '\\') {
          return { start: comment.start, end: comment.end, body: comment.start, coveredEnd: close };
        }
        const scheme = text.indexOf('://', body);
        if (!wrapped && first.end === this.#closes && scheme >= body && scheme < close) {
          return { start: comment.start, end: comment.end, body: comment.start, coveredEnd: comment.end };
        }
      }
    }
    if (wrapped || first.end !== this.#closes || !this.#open?.secret || !routerOsLineJoin(text)) return;
    const last = words.at(-1);
    if (!last || last.start <= first.end || last.end !== text.length || !text.startsWith(ROUTEROS_XAUTH, last.start)) return;
    const body = last.start + ROUTEROS_XAUTH.length;
    if (body >= text.length - 1 || openQuoteAt(text) !== body - 1) return;
    const next = this.#texts[i + 1];
    if (!next || next.length > MAX_LINE_LENGTH) return;
    const close = closingQuoteAt(next, 0);
    if (close < 1 || !next.slice(0, close).trim() || next.slice(close + 1).trim() !== '') return;
    return { start: last.start, end: text.length - 1, body, coveredEnd: text.length - 1 };
  }

  /** Read one complete credential on the opening line of an already bounded Junos comment. */
  #blockCommentCredential(claims: LineClaims, text: string): void {
    const leader = JUNOS_KEY_COMMENT.exec(text)?.[0];
    if (leader === undefined) return;
    const offset = leader.length;
    const statement = text.slice(offset);
    const words = this.#words(statement);
    const key = words[1];
    if (words.length !== 2 || !key) return;
    const range = tokenValue(statement, key.start, key.end);
    if (!range || (key.quoted && !closedQuote(statement, { ...key, end: range[1] + 1 }))) return;
    const [start, end] = range;
    if (!claims.free(offset + start, offset + end)) return;
    const span = this.#spans(statement).find((value) => value.start === start && value.end === end);
    if (!span) return;
    const first = claims.list.length;
    const held = this.#held.length;
    this.#secret(claims, text, offset + start, offset + end, span.kind, false);
    this.#rememberAdditionalText(text, claims.list, first, held);
  }

  /**
   * Free text from `start` to `end` of the line: replaced whole, or with `keepText` kept, all but the
   * secrets the span finder reads in it (a `\n`, `\r` or `\t` escape is read as a blank),
   * each replaced as a secret.
   */
  #freeText(claims: LineClaims, text: string, end: number, start = 0, collect = false, context: SecretLineContext = {}): void {
    if (!this.#keepText) {
      claims.add(start, end, 'text', 'plain');
      if (!collect) return;
    }
    const kept = new LineClaims(text.slice(start, end).replace(/\\[nrt]/g, '  '));
    this.#policy = NO_POLICY;
    for (const span of secretSpans(kept.text, context)) this.#secret(kept, kept.text, span.start, span.end, span.kind, false);
    for (const c of kept.list) {
      const from = c.start + start;
      const to = c.end + start;
      if (this.#keepText) claims.add(from, to, c.category, c.how);
      else this.#held.push({ value: text.slice(from, to), category: c.category });
    }
  }

  /** Where the text of a banner's last line ends, from where its delimiter stands (-1: not on the line). */
  #textEnd(at: number, to: number): number {
    return at < 0 ? to : Math.min(at, to);
  }

  /**
   * Where the text of a banner's last line ends as `bannerText` reads the banner's first line. Where its
   * delimiter and the parser's disagree, the text runs to the further of the two ends (fail safe).
   */
  #ownTextEnd(opaque: OpaqueLine, text: string, to: number): number {
    if (opaque.opened === undefined) return 0;
    const own = bannerText(this.#texts[opaque.opened] ?? '')?.delimiter ?? '';
    return this.#textEnd(delimiterAt(text, own, 0), to);
  }

  /**
   * Rules 2 to 4 on a statement or a comment, in the order that keeps one value one claim: free text
   * first (it is replaced whole, so a secret inside it needs no claim of its own), then URL
   * credentials, secrets, identity. `continues`: the statement the text takes up (`#statementTail`).
   */
  #statement(claims: LineClaims, text: string, parents: readonly string[], snmp: boolean, whole: boolean, comment: boolean, continues = '', xmlBanners?: readonly Span[], quotedOffset = 0, brace?: BraceBannerLine): void {
    this.#continuing = continues;
    this.#parents = parents;
    const readQuotedText = this.#keepText ? ({ start, end }: Span) => {
      this.#keptQuotes.push({ start: start + quotedOffset, end: end + quotedOffset });
    } : undefined;
    let source = text;
    if (brace && !comment) {
      let at = 0;
      const parts: string[] = [];
      for (const { start, end } of brace.bodies) {
        if (end > text.length) break;
        const first = claims.list.length;
        const held = this.#held.length;
        this.#freeText(claims, text, end, start, true);
        // The whole body gets first claim on its own operands, before an overlapping raw URL claim.
        this.#rememberAdditionalText(text, claims.list, this.#keepText ? first : claims.list.length, held);
        parts.push(text.slice(at, start), ' '.repeat(end - start));
        at = end;
      }
      if (brace.host && brace.host.end <= text.length) {
        const { start, end } = brace.host;
        parts.push(text.slice(at, start), ' '.repeat(end - start));
        at = end;
      }
      parts.push(text.slice(at));
      source = parts.join('');
    }
    const values = identityValues(source, this.#vendorId, { keepText: this.#keepText, comment, parents, words: this.#words, continues, xmlBanners, readQuotedText });
    // After a split value, a whole setting wins over the text inside it. Otherwise a comment
    // produces two adjacent placeholders that look like a new secret on the next pass.
    const split = whole && this.#closes > 0 && (!this.#vendorId || this.#vendorId === 'mikrotik-routeros') && text.includes('=');
    let visible: string[] | undefined;
    let end = 0;
    if (!split) {
      for (const v of values) {
        if (v.kind === 'text') claims.add(v.start, v.end, 'text', 'plain');
        else if (v.kind === 'banner') {
          this.#freeText(claims, text, v.end, v.start, true);
          // Keep the delimiters and offsets. The banner's characters cannot become
          // statements or move a quote boundary in the regular statement reader.
          (visible ??= []).push(source.slice(end, v.start), ' '.repeat(v.end - v.start));
          end = v.end;
        }
      }
    }
    if (visible) visible.push(source.slice(end));
    const statement = visible?.join('') ?? source;
    // the banner keyword may stand in the statement the text takes up: the text after it is read joined to it
    const joined = continues === '' ? statement : continues + statement;
    if (!brace && !comment && BANNER_HINT.test(joined)) {
      const banner = bannerText(joined, this.#words, visible !== undefined);
      const at = continues.length;
      if (banner && banner.end > at) this.#freeText(claims, text, banner.end - at, Math.max(banner.start, at) - at);
    }
    claimUrlCredentials(claims);
    if (comment) {
      // a kept comment may hold a commented-out statement: its secrets are still secrets. A kept
      // header and a real directive are machine-written and go through rules 5 to 7 only.
      if (this.#keepText && !isDirectiveComment(text) && !KEPT_COMMENT.some((re) => re.test(text))) this.#secrets(claims, text, false, false, NO_POLICY);
    } else {
      this.#secrets(claims, statement, snmp, whole, notASecretSpans(statement, parents, this.#words, continues, this.#vendorId), split);
    }
    for (const v of values) {
      if (!split && (v.kind === 'text' || v.kind === 'banner')) continue;
      claims.add(v.start, v.end, v.category, v.kind === 'domain' ? 'domain' : v.kind === 'mac' ? 'mac' : 'plain');
    }
    // the index's own spans, where no claim of the statement already holds all of them: a value a claim
    // takes in whole stays one value
    this.#own = claims.list.length;
    for (const span of this.#later.splice(0)) {
      if (!claims.list.some((c) => c.start <= span.start && span.end <= c.end)) this.#secret(claims, text, span.start, span.end, span.kind, false);
    }
    if (brace?.host && !comment && brace.host.end <= text.length) {
      this.#statementTail(claims, '', brace.host.start, ['system'], snmp, undefined, brace.host.end);
    }
  }

  /**
   * `#statement` on the rest of the line from offset `at`, which takes up the statement `head` (the words
   * before a value that an earlier line left open, '' for none): the readers read the rest after `head`
   * (`SecretLineContext.continues`), and what they find in the rest is claimed.
   */
  #statementTail(claims: LineClaims, head: string, at: number, parents: readonly string[], snmp: boolean, xmlBanners?: readonly Span[], to = claims.text.length): void {
    const rest = claims.text.slice(at, to);
    if (rest.trim() === '') return;
    const tail = new LineClaims(rest);
    // the rest is read on its own claims: none of them is a value an earlier line opened
    const closes = this.#closes;
    this.#closes = 0;
    const banners = xmlBanners?.filter((span) => span.start >= at).map(({ start, end }) => ({ start: start - at, end: end - at }));
    this.#statement(tail, rest, parents, snmp, false, false, head, banners, at);
    this.#closes = closes;
    this.#continuing = '';
    for (const c of tail.list) claims.add(c.start + at, c.end + at, c.category, c.how);
  }

  /**
   * A line inside a value left open on a line before (rule 4). The value is free text, or a secret
   * when its keyword said so. An unbalanced quote can make statements look like such a value, so the
   * line is also read as a statement (fail safe), and what follows the close is the rest of the
   * statement that opened the value. False when the line is not part of the value after all.
   */
  #inOpenValue(claims: LineClaims, open: OpenValue, text: string, parents: readonly string[], snmp: boolean, xmlBanners: readonly Span[] | undefined, i: number): boolean {
    const bounded = open.braceTail?.line === i && text[open.braceTail.at] === '"' ? open.braceTail.at : undefined;
    const close = bounded ?? this.#closeOf(open.close, text, 0);
    if (close < 0 && open.close !== '"' && text.includes('<')) {
      this.#open = undefined; // other markup before the closing tag: not this element's text
      return false;
    }
    const end = close < 0 ? text.length : close;
    if (open.secret) claims.add(0, end, 'secret', 'plain');
    // kept text that an earlier line left open: a line that does not close it is read as a statement below
    else if (close >= 0 || !this.#keepText) {
      this.#freeText(claims, text, end, 0, bounded !== undefined);
      if (this.#keepText && close >= 0 && open.close === '"' && open.snmp) {
        this.#keptQuotes.push({ start: 0, end, context: SNMP_TEXT });
      }
    }
    if (close >= 0) {
      this.#open = undefined;
      const after = close + open.close.length;
      // a quote left open after the close: this quote opened a value of the line's own statement
      // (`snmp-server location "DC1"` after a stray quote), so the line is read whole below
      if (open.close !== '"' || quotesIn(text.slice(after)) % 2 === 0) {
        this.#statementTail(claims, open.close === '"' ? open.head : '', after, open.parents, open.snmp, xmlBanners);
        this.#continues(claims, text, open.snmp);
        return true;
      }
    }
    this.#closes = Math.max(this.#closes, end);
    this.#statement(claims, text, parents, snmp, false, isComment(text), '', xmlBanners);
    if (close < 0) this.#keepBackslash(claims, text);
    return true;
  }

  /** A `\` that ends a line of an open value continues the line (RouterOS): it is not part of the value. */
  #keepBackslash(claims: LineClaims, text: string): void {
    if (text.endsWith('\\') && claims.text.length === text.length) claims.shorten(text.length - 1);
  }

  /** The offset of what closes an open value (`"` or a closing tag) at or after `from`, or -1. */
  #closeOf(close: string, text: string, from: number): number {
    return close === '"' ? closingQuoteAt(text, from) : text.indexOf(close, from);
  }

  /** Rule 2: the secret spans of a statement; on a `whole` line every token is one (ruling A2). */
  #secrets(claims: LineClaims, text: string, snmp: boolean, whole: boolean, policy: readonly PolicySpan[], split = false): void {
    // in an SNMP section a community is one, also in routing policy
    this.#policy = snmp ? policy.filter((p) => !p.routing) : policy;
    const continues = this.#continuing;
    // Inside a section (`line vty 0 4` > `password all`) the word after `password` is the password; unknown, an
    // indented line counts as nested (`SecretLineContext.nested`)
    const context: SecretLineContext = { ...(snmp ? { snmp: true } : {}), ...(this.#nested ? { nested: true } : {}), ...(continues ? { continues } : {}) };
    if (whole) {
      // A line below a bare keyword is a value, every word of it (ruling A2). The one exception is a
      // keyword that names a value of the line itself (`pre-shared-key {` > `ckn <v>; cak "<v>";`):
      // the tables know the word and find its value after it, so the word is configuration.
      const own = this.#spans(text, context);
      // A split value may end before another setting. Its whole token is masked below, but
      // the setting's value must also be replaced where it occurs without the name.
      if (text.includes('=')) this.#heldIn(text, 0, text.length, own.filter((span) => text[wordBefore(text, span.start)[1]] === '='));
      const tokens = this.#words(text);
      // `key {` > `file <name>`: the word names what follows it
      const from = tokens.length > 1 && tokens[0]?.word === 'file' ? 1 : 0;
      for (let k = from; k < tokens.length; k++) {
        const token = tokens[k];
        if (!token) continue;
        const names =
          !token.quoted &&
          // a `name=` word holds its own value: it names nothing after it
          !token.word.includes('=') &&
          own.some((span) => span.start >= token.end) &&
          // a word that holds a secret itself is no name (`password=<v>`, or a keyword and its value read as one word)
          !own.some((span) => span.start < token.end && span.end > token.start) &&
          isSecretKeyword(token.word, context);
        if (names) continue;
        // The opening quote in name="value" is inside the token. Take its closing quote too.
        if (split && token.start >= this.#closes && !token.quoted && token.word.includes('=')) {
          this.#secret(claims, text, token.start, token.end, 'value', false);
          continue;
        }
        const value = tokenValue(text, token.start, token.end);
        if (value) this.#secret(claims, text, value[0], value[1], 'value', false);
      }
      return;
    }
    // A line that starts with markup is read without it, outside a section (`SecretLineContext.markup`)
    const markup = (continues.trim() === '' ? text : continues).trimStart().startsWith('<');
    const spans = this.#spans(text, markup ? { ...(snmp ? { snmp: true } : {}), ...(continues ? { continues } : {}), markup } : context);
    for (let k = 0; k < spans.length; k++) {
      const span = spans[k];
      if (!span) continue;
      const value = text.slice(span.start, span.end);
      const keyId =
        (!span.earlier && isSmallNumber(value) && this.#isKeyId(text, span.start, span.end, spans[k - 1]?.end ?? -1, k + 1 < spans.length)) ||
        (isNumberUpTo(value, NTP_KEY_DIGITS) && isNtpKeyNumber(text, span.start));
      this.#secret(claims, text, span.start, span.end, span.kind, keyId);
    }
    // The spans of the line as the document's secret index reads it (`secretSpans`), also those of the view
    // that reads its quotes as blanks (`username a"b="c " password 0 <v>`): each that no span above meets is
    // claimed once the statement's other values are (`#statement`). They decide no key number, so a number
    // they stand beside stays one. A line without a quote has no such view: its spans are those above. On a
    // line that starts with markup in a file that is not XML, each outside a tag is claimed too: text after
    // a tag is statement there (`<!-- x --> password <v>`); a `<` right before a value is the value's own
    if (markup ? !this.#structure.xml : text.includes('"') || text.includes("'") || continues !== '') {
      this.#later = secretSpans(text, context).filter(
        (span) => !spans.some((s) => s.start < span.end && span.start < s.end) && !(markup && text.lastIndexOf('<', span.start - 2) > text.lastIndexOf('>', span.start))
      );
    }
    // Junos marks a line that holds a secret itself: when the tables found none in it, the value before the marker is
    // one (the claim of a value an earlier line opened or continued, `#closes`, is not found in it)
    if (!text.includes('SECRET-DATA')) return;
    const tokens = this.#words(text);
    const marker = tokens[tokens.length - 2];
    const before = tokens[tokens.length - 3];
    if (!marker || !before || text.slice(marker.start, marker.end) !== '##' || tokens[tokens.length - 1]?.word !== 'secret-data') return;
    if (claims.list.some((c) => c.start >= this.#closes && c.end <= marker.start && SECRET_CATEGORIES.includes(c.category))) return;
    const value = tokenValue(text, before.start, before.end);
    if (value) this.#secret(claims, text, value[0], value[1], 'value', false);
  }

  /**
   * A small number in a key-id position, not a secret: another value follows it or stands right
   * before it (`authentication-key 1 md5 <v>`, `md5 <v> 7`), or it follows `trusted-key`, `key-id`
   * or an NTP `key`. Never the value of a `name=value` setting, and never the only value after
   * `password`, `secret`, `community` or `key-string`. The same holds once the value beside it is a
   * placeholder, so a second run agrees (D2.3).
   */
  #isKeyId(text: string, start: number, end: number, previousEnd: number, another: boolean): boolean {
    const [from, to] = wordBefore(text, start);
    if (text[to] === '=') return false;
    if (another || hasKeptWordAfter(text, end)) return true;
    const word = tokenValue(text, from, to);
    if (word && (word[1] === previousEnd || isKeptValue(text.slice(word[0], word[1])))) return true;
    const name = text.slice(from, to).toLowerCase();
    return name === 'trusted-key' || name === 'key-id' || (name === 'key' && NTP_WORD.test(text));
  }

  #secret(claims: LineClaims, text: string, start: number, end: number, kind: SecretSpanKind, keyId: boolean): void {
    const value = text.slice(start, end);
    // a lone `\` continues the line: the value is on the next one
    // a placeholder of ours stays; one of another shape may be the real secret and is claimed below
    if (keyId || value === '\\' || isOwnValue(value) || isSecretDataMarker(value)) return;
    const community = kind === 'community' || (kind === 'xml' && xmlNameBefore(text, start).includes('community'));
    const [from, to] = wordBefore(text, start);
    const before = text.slice(from, to).toLowerCase();
    // inside a statement that holds a policy word where the tables expect a secret; in routing policy only a
    // community the tables read after another word than `community` (`term TAG-COMMUNITY from`)
    for (const span of this.#policy) if (start >= span.start && start < span.end && (!span.routing || (community && before !== 'community'))) return;
    // an option of the statement that the tables took for a value
    const head = this.#words(text.length > 200 ? text.slice(0, 200) : text);
    if (isOptionValue(value, before, head[0]?.word ?? '', head[1]?.word ?? '')) return;
    // a structured secret keeps its scheme whatever found it (ruling A4), with its storage word
    if (!isForeignPlaceholder(value) && (kind === 'blob' || isBlobText(value))) {
      claims.add(withStorageWord(text, start, end), end, 'secret', 'blob');
      this.#heldIn(text, start, end);
      return;
    }
    if (community && isKeptCommunity(value)) return;
    claims.add(start, end, community ? 'snmp-community' : 'secret', 'plain');
  }

  /**
   * Records secret values inside larger claims, including URL passwords and XML texts in a blob
   * (`$9$...<password>v</password>`, `$9$...-ftp://u:v@h`): the blob's replacement hides them on this
   * line, and each is a value of its own, replaced wherever else it stands.
   */
  #heldIn(text: string, start: number, end: number, spans?: readonly SecretSpan[]): void {
    if (!spans && !text.includes('://') && !text.includes('</')) return;
    for (const span of spans ?? patternSpans(text)) {
      if (span.kind === 'blob' || span.start < start || span.end > end || (span.start === start && span.end === end)) continue;
      // A setting that itself continues ends before the backslash, as in #continues.
      const to = spans && span.end === text.length && text.endsWith('\\') ? span.end - 1 : span.end;
      const value = text.slice(span.start, to);
      if (isOwnValue(value) || isKeptValue(value) || isSecretDataMarker(value)) continue;
      const community = span.kind === 'community' || (span.kind === 'xml' && xmlNameBefore(text, span.start).includes('community'));
      if (community && isKeptCommunity(value)) continue;
      this.#held.push({ value, category: community ? 'snmp-community' : 'secret' });
    }
  }

  /** A statement that leaves a value open: the lines up to its closing quote or tag are that value (rule 4). */
  #opens(i: number, text: string, claims: LineClaims, parents: readonly string[], snmp: boolean): void {
    if (text.trimStart().startsWith('<')) {
      const element = openXmlText(text);
      if (!element) return;
      // a secret the index's spans alone found (`#later`) leaves the element's text as it is
      const secret = claims.list.some((c, k) => k < this.#own && c.end > element.at && SECRET_CATEGORIES.includes(c.category)) || isXmlSecretName(element.name);
      if (secret) claims.add(element.at, text.length, 'secret', 'plain');
      else if (!this.#keepText) claims.add(element.at, text.length, 'text', 'plain');
      this.#open = { close: `</${element.name}>`, secret, head: '', parents, snmp };
      return;
    }
    const quote = openQuoteAt(text);
    if (quote < 0) return;
    // the opening quote stays in the line (D2.1)
    claims.uncover(quote);
    // the parser's own block, or no closing quote in the rest of the file: one line
    if (!this.#quotesRunOn || this.#structure.opaque.has(i + 1) || this.#lastQuoteLine <= i) return;
    const secret = claims.holdsAfter(quote, SECRET_CATEGORIES);
    if (secret) claims.add(quote + 1, text.length, 'secret', 'plain');
    else if (!this.#keepText) {
      // one value: text a statement rule found inside it (up to an escaped quote) is part of it
      claims.release(quote, 'text');
      claims.add(quote + 1, text.length, 'text', 'plain');
    }
    this.#keepBackslash(claims, text);
    let word = quote;
    while (word > 0 && !isBlankAt(text, word - 1)) word--;
    const open: OpenValue = { close: '"', secret, head: text.slice(0, word), parents, snmp };
    const brace = !this.#keepText && !secret ? this.#structure.braceContinuations?.get(i) : undefined;
    if (brace?.open === quote) open.braceTail = { line: i + 1, at: brace.close };
    this.#open = open;
  }

  /**
   * A line that ends in `\` continues on the next one (RouterOS). When its last value runs up to the
   * `\`, or the `\` stands where the value of a setting would (`key=\`), the first word of the next
   * line is the rest of that value; the `\` itself stays.
   */
  #continues(claims: LineClaims, text: string, snmp: boolean): void {
    const at = text.length - 1;
    if (text[at] !== '\\' || at === 0) return;
    const last = claims.shorten(at);
    if (last) {
      if (last.category !== 'text') this.#carry = last.category;
      return;
    }
    if (text[at - 1] !== '=') return;
    // the setting the `\` stands in for: when the finder reads the `\` as a secret setting's value
    // (`password=\`), or as the end of one a quote before it runs on to (`name=19" password=\` in an SNMP
    // section), also when the line is read outside its section, the next line's first word is that value
    const value =
      secretSpans(text, snmp ? { snmp } : {}).find((s) => s.start <= at && at < s.end) ?? (snmp ? secretSpans(text).find((s) => s.start <= at && at < s.end) : undefined);
    if (value) this.#carry = value.kind === 'community' ? 'snmp-community' : 'secret';
  }
}
