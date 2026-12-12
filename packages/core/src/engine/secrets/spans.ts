// packages/core/src/engine/secrets/spans.ts
//
// The finder: where the secret values of a line are, and the spans they make.

import { isAsciiSpace } from '../../parser/controlChars';
import { type Token, type Tokenizer, asciiLower, hasQuoteInWord, tokenize, tokenizeOpeningEveryQuote } from './tokens';
import { AUTH_ALGORITHMS, BLOBS, BLOB_HINT, CDATA_CLOSE, CDATA_OPEN, CHAR_CLASS, COMMUNITY_OPTIONS, FHRP, KEY_FORMATS, KEY_NOT_SECRET, MIN_NUMBER_PIECE, MIN_PIECE, MODES_WITHOUT_SECRET, NETLOGIN_OPTIONS, OPTION_WORD, PASSPHRASE_POLICY, PASSWORD_POLICIES, PASSWORD_TYPE_WORDS, PEM_ARMOR, PIECE_SPLIT, PRIV_ALGORITHMS, ROUTEROS_VERBS, SECRET_HINT, SKIP_ALWAYS, SKIP_AOS_PASSWORD, SKIP_AOS_PASSWORD_BEFORE, SKIP_IKE, SKIP_NONE, SKIP_PAIRS, SKIP_TEXT, SKIP_VRP_COMMUNITY, SNMP_ACCESS, SNMP_HOST_FLAGS, SNMP_HOST_NO_SECRET, SNMP_HOST_OPTIONS, STORAGE_WORDS, URL_PASSWORD, WHOLE_BLOBS, XML_SECRET, isAesC, isAlgorithm, isCommunityWord, isDefaultCommunity, isKeyword, isModeWord, isNetSnmpCommunity, isNetSnmpPassphrase, isNumber, isSecretSetting, isSnmpWord, isSpelledKeyword } from './keywords';

/**
 * Context of a line: whether it sits in an SNMP section
 * (`snmp { community x }`). Unknown (the default), `community` is a secret
 * keyword on a line with an `snmp...` word or before a quoted value; known
 * not to be SNMP, only on a line with an `snmp...` word.
 *
 * `nested`: whether the line sits inside a section. The top-level password
 * commands (`password complexity`, `password all`, `password encryption aes`)
 * have no value; inside a section (`line vty 0 4` > `password all`) the word
 * after `password` is the password. Unknown, a line that starts with
 * whitespace is nested.
 */
export interface SecretLineContext {
  snmp?: boolean;
  nested?: boolean;
  /**
   * All of the line is part of another secret's value (below a bare secret keyword, `secret {` >
   * `<value>;`, or cut from the line of a secret's value): each of its words is a secret, beside a value
   * of a keyword of the line's own too (`<value> { password <v2>; }`), and a default community name in
   * it is masked like any other word (`set snmp community public community private` > `community ****`).
   */
  whole?: boolean;
  /**
   * The line is nested only because its level is a guess (a top-level statement that may belong to the
   * section before it): NX-OS `password strength-check` there is the command, as at the top level.
   */
  guessed?: boolean;
  /**
   * The line takes up a statement that an earlier line began: `continues` is that statement as written,
   * up to the value it left open (`/user add ` of `/user add comment="a` > `b" name=c password=d`). The
   * line's words are read after it, so its path and keywords give the line's values their meaning; only
   * spans on the line itself are given. The config sanitiser sets it; the engine never does.
   * `continues` and `markup` are read only for the configuration sanitiser (`secretSpans` and the quote
   * readings): `maskSecretText`, `maskSecretWords` and the other projections pass over them.
   */
  continues?: string;
  /**
   * An XML line read as the config sanitiser reads it: secret elements as written, and keyword values from
   * the line without its markup, each cut to what its quotes hold, and a `name="…"` attribute the name of
   * an element, not an SNMP community. The engine never sets it.
   */
  markup?: boolean;
}

/** Raw coordinates of a parser-owned deactivation directive. @internal */
export type DeactivationMarker = readonly [start: number, end: number];

let deactivationMarkers: WeakMap<SecretLineContext, { source: string; marker: DeactivationMarker }> | undefined;

/** Associates syntax with this exact source line without adding fields to its context. @internal */
export const keepDeactivationMarker = (context: SecretLineContext, source: string, marker: DeactivationMarker): void => {
  (deactivationMarkers ??= new WeakMap()).set(context, { source, marker });
};

/** The raw part of a proved XML password body on its opening line. @internal */
export interface XmlPasswordOpener {
  readonly source: string;
  readonly start: number;
  readonly end: number;
}

let xmlPasswordOpeners: WeakMap<SecretLineContext, XmlPasswordOpener> | undefined;

/** Binds the raw parser interval to only the source line it indexes. @internal */
export const keepXmlPasswordOpener = (context: SecretLineContext, opener: XmlPasswordOpener): void => {
  (xmlPasswordOpeners ??= new WeakMap()).set(context, opener);
};

/** A leading directive from the parse, never a spelling inferred from whole text alone. @internal */
export const deactivationMarkerAt = (line: string, context: SecretLineContext): DeactivationMarker | undefined => {
  const known = context.whole ? deactivationMarkers?.get(context) : undefined;
  return known?.source === line ? known.marker : undefined;
};

/** The raw authentication operand of one proved classic SR OS child. @internal */
export interface ClassicSrosAuthSlot {
  readonly source: string;
  readonly start: number;
  readonly end: number;
  readonly algorithm?: readonly [start: number, end: number];
}

let classicSrosByContext: WeakMap<SecretLineContext, ClassicSrosAuthSlot> | undefined;
let classicSrosAlgorithm: WeakMap<SecretSpan, NonNullable<ClassicSrosAuthSlot['algorithm']>> | undefined;

/** The equal-spelling algorithm of a distinct, supplemental authentication span. @internal */
export const classicSrosAlgorithmOf = (span: SecretSpan): ClassicSrosAuthSlot['algorithm'] => classicSrosAlgorithm?.get(span);

/** Bind a parser-proved slot to this exact text without changing the public context. @internal */
export const keepClassicSrosAuth = (context: SecretLineContext, slot: ClassicSrosAuthSlot): void => {
  (classicSrosByContext ??= new WeakMap()).set(context, slot);
};

/** One line being scanned: its tokens and facts worked out once. */
interface LineScan {
  source: string;
  tokens: readonly Token[];
  /** The source as written, where a token's spelling can be checked before treating it as syntax. */
  roleText: string | undefined;
  snmp: boolean | undefined;
  /** The line sits inside a section (`SecretLineContext.nested`). */
  nested: boolean;
  /** `SecretLineContext.guessed`. */
  guessed: boolean | undefined;
  /** The line has an `snmp...` word (worked out on first use). */
  snmpLine?: boolean;
  /**
   * Set by `valueAfter`: where the value of the current keyword starts when read as before these rules
   * (an own skip word at any position, quoted or not; the VRP community form only on `snmp-agent` lines
   * or first in a section). When that is further on, it is a value too, so a line is never masked less
   * than before (`community cipher acl`, `password plaintext manager <v>`, `community "read" <v>`).
   */
  extra: number[];
  /**
   * Set by `valueAfter`: one more value of the current keyword, -1 when none. After `undo`/`no`, a word
   * other than the access word is the community name, as before; the name the VRP form would give
   * (`undo snmp-agent community cipher <v>`) is masked too, and never shown as a default name.
   */
  also: number;
  /**
   * Set by `valueAfter`: the arguments of `user-name`, `type`, `address`, `hostname` and `level` between the
   * word that was the value before these rules and the value now (`password all user-name <x> plaintext <v>`).
   * They were masked with that value and still are; never shown as a default name.
   */
  args: number[];
  /**
   * Set by `valueAfter`: the current keyword is a line password (`password` first, inside a section). Its
   * value may hold spaces (`line vty 0 4` > `password operator 52`), so every word from the value on is one.
   */
  rest: boolean;
  /**
   * Set by `valueAfter`: where the value of the current keyword started before these rules, -1 when it had
   * none. Scanning went on after that word, so a keyword behind it is still read (`findValues`).
   */
  before: number;
  /**
   * Set by `valueAfter`: the value follows an access word or an index that was the value before these rules (EXOS
   * `community readonly <v>`, `community <index> name <v>`). It was then read as a word after that value, shown only as an option word, so
   * it is shown as a default name only where it reads as one (`public`, not `Private`).
   */
  access: boolean;
  /** Set by `valueAfter`: a policy word stands between the keyword and its value (`ValueStart.policy`). */
  policy?: boolean;
  /** Set by `valueAfter`: the value is an SNMPv3 key spelled as a listed keyword; every piece of it is masked (`ValueStart.word`). */
  key?: boolean;
  /** Syntax with the same spelling as the key, kept at this token's offset. */
  sameSpellingSyntax: Token | undefined;
  /**
   * Set by `valueAfter`: what the keyword a value is spelled like took before (`rocommunity example-auth-key 7 <v>`): values,
   * never a community, as before.
   */
  was: number[];
}

const hasSnmpWord = (scan: LineScan): boolean => (scan.snmpLine ??= scan.tokens.some((t) => isSnmpWord(t.word)));

const isPasswordPolicy = (tokens: readonly Token[], i: number): boolean => {
  const after = tokens.slice(i + 1);
  return !after.some((t) => t.quoted) && PASSWORD_POLICIES.includes(after.map((t) => t.word).join(' '));
};

/** An authentication or privacy algorithm named without quotes, listed. */
const isListedAlgorithm = (token: Token | undefined): boolean =>
  token !== undefined && !token.quoted && (AUTH_ALGORITHMS.has(token.word) || PRIV_ALGORITHMS.has(token.word));

/**
 * The key after a `hex`, `clear` or `encrypted` marker at `at`, or after a key size there (EXOS `authentication md5
 * hex <v>`, `privacy aes 128 hex <v>`, IOS XR `auth md5 clear <v>`, `snmp-server community encrypted <v>`); -1 when
 * there is no such marker.
 * The marker is read as the value, as before, and the key is a value too (`LineScan.also`).
 */
const keyAfterMarker = (tokens: readonly Token[], at: number, scan?: LineScan): number => {
  if (isNumber(tokens[at]?.word ?? '')) at += 1;
  const word = tokens[at]?.word;
  const next = tokens[at + 1]?.word ?? '';
  // after `encrypted` a word that starts a value of its own is read as before: as that value's keyword. One that starts
  // none is the community, and so is one spelled like a keyword (`example-my-secret RO`) unless the word after it starts
  // a value (`authentication-key snmp-community <v>`); scanning from the marker still reads it as a keyword
  return (word === 'hex' || word === 'clear' || (word === 'encrypted' && (scan ? !startsValue(scan, at + 1) || (isSpelledKeyword(next) && !startsValue(scan, at + 2)) : !mayStartSecret(next)))) && at + 1 < tokens.length ? at + 1 : -1;
};

/**
 * The key after the value word at `v`, -1 when that word is not one a key follows; the word stays the value,
 * as before. A `hex` or `clear` marker, after a key size (EXOS `authentication md5 hex <v>`, IOS XR `auth md5
 * clear <v>`, `ntp authentication-key 1 md5 clear <v>`); an algorithm the lists do not name (VRP
 * `authentication-mode sha2-224 [cipher] <v>`, `privacy-mode 3des168 <v>`); a key number after an algorithm,
 * last but one (EXOS `authentication encrypted md5 1 <v>`).
 */
const keyAfterValue = (tokens: readonly Token[], v: number, keyword?: string, scan?: LineScan): number => {
  const word = tokens[v]?.word ?? '';
  if (isAlgorithm(word)) return skipStorageWords(tokens, v + 1, SKIP_ALWAYS, true, false, keyword);
  return isNumber(word) && v + 2 === tokens.length && isAlgorithm(tokens[v - 1]?.word ?? '') ? v + 1 : keyAfterMarker(tokens, v, scan);
};

/** An SNMPv3 authentication key before token `i`: `auth <algorithm>` or `authentication [hash] <algorithm>`, quoted or not (fail closed). */
const hasAuthBefore = (tokens: readonly Token[], i: number): boolean =>
  tokens.some((t, j) => j < i && (t.word === 'auth' || t.word === 'authentication') && isAlgorithm(tokens[t.word === 'authentication' && tokens[j + 1]?.word === 'hash' ? j + 2 : j + 1]?.word ?? ''));

/** The all-digit hexadecimal cipher key before a separate ESP authentication clause. */
const numericEspKey = (tokens: readonly Token[], cipher: number): number => {
  if (tokens[cipher - 1]?.word !== 'esp' || tokens[cipher - 5]?.word !== 'encryption') return -1;
  const algorithm = tokens[cipher]?.word;
  if (algorithm !== 'aes-cbc' && algorithm !== '3des' && algorithm !== 'des') return -1;
  let key = cipher + 1;
  if (algorithm === 'aes-cbc' && /^(?:128|192|256)$/.test(tokens[key]?.word ?? '')) key++;
  if (/^[07]$/.test(tokens[key]?.word ?? '') && !tokens[key]?.quoted) key++;
  const auth = tokens[key + 1];
  return /^\d{16,}$/.test(tokens[key]?.word ?? '') && !auth?.quoted && /^(?:md5|sha1)$/.test(auth?.word ?? '') && tokens[key + 2] ? key : -1;
};

/** A syntax word has its own unquoted spelling in the source, without lexer normalisation of punctuation. */
const roleWord = ({ tokens, roleText }: Pick<LineScan, 'tokens' | 'roleText'>, i: number): string | undefined => {
  const token = tokens[i];
  if (roleText === undefined || !token || token.quoted || token.end - token.start !== token.word.length) return;
  return asciiLower(roleText.slice(token.start, token.end)) === token.word ? token.word : undefined;
};

/**
 * Validates the raw terminal operands of the classic hashed child. Its caller proves the user and SNMP
 * ancestry. Only the authentication operand is additional: the ordinary reader still masks the rest.
 * @internal
 */
export const classicSrosAuthSlot = (source: string): ClassicSrosAuthSlot | undefined => {
  const tokens = tokenize(source);
  const raw = { tokens, roleText: source };
  if (tokens.length !== 7 || roleWord(raw, 0) !== 'authentication' || roleWord(raw, 1) !== 'hash' ||
      roleWord(raw, 2) !== 'md5' || roleWord(raw, 4) !== 'privacy' || roleWord(raw, 5) !== 'des-key' ||
      !roleWord(raw, 3) || !roleWord(raw, 6)) return undefined;
  const auth = tokens[3];
  const algorithm = tokens[2];
  if (!auth || !algorithm) return undefined;
  const slot = { source, start: auth.start, end: auth.end };
  return Object.freeze(auth.word === algorithm.word
    ? { ...slot, algorithm: Object.freeze([algorithm.start, algorithm.end] as const) }
    : slot);
};

const shortSnmpAuth = (scan: LineScan, auth: number): boolean => {
  if (auth < 3 || roleWord(scan, 1) !== 'user' || roleWord(scan, auth) !== 'auth') return false;
  const algorithm = roleWord(scan, auth + 1);
  if (!algorithm || !(AUTH_ALGORITHMS.has(algorithm) || /^sha-?(?:1|224|256|384|512)$/.test(algorithm))) return false;
  const lead = roleWord(scan, 0);
  if (lead === 'snmpv3') return auth === 3;
  if (lead !== 'snmp-server') return false;
  return auth < 5 || (roleWord(scan, 4) === 'v3' && (auth === 5 || (auth === 6 && roleWord(scan, 5) === 'encrypted')));
};

/** An auth passphrase named `encrypted` followed by a complete short privacy clause. */
const encryptedAuthKey = (scan: LineScan, auth: number): boolean => {
  const { tokens } = scan;
  if (!shortSnmpAuth(scan, auth) || tokens[auth + 2]?.word !== 'encrypted' || roleWord(scan, auth + 3) !== 'priv') return false;
  const algorithm = roleWord(scan, auth + 4);
  if (!algorithm || !PRIV_ALGORITHMS.has(algorithm)) return false;
  let key = auth + 5;
  if (algorithm === 'aes' && /^(?:128|192|256)$/.test(roleWord(scan, key) ?? '')) key++;
  return Boolean(tokens[key]?.word) && roleWord(scan, key) !== 'access';
};

/** A complete EXOS or SR OS user command with a long auth operand and its own privacy key. */
const longSnmpAuth = (scan: LineScan, auth: number, key: number): boolean => {
  const { tokens } = scan;
  if (roleWord(scan, 0) !== 'configure' || roleWord(scan, auth) !== 'authentication' || !tokens[key]?.word || roleWord(scan, key + 1) !== 'privacy') return false;
  const algorithm = roleWord(scan, key - 1);
  if (algorithm !== 'md5' && algorithm !== 'sha') return false;
  let value = key + 2;
  if (roleWord(scan, 1) === 'snmpv3' && roleWord(scan, 2) === 'add' && roleWord(scan, 3) === 'user') {
    const afterUser = roleWord(scan, 4) === 'hex' ? 6 : 5;
    if (auth !== (roleWord(scan, afterUser) === 'engine-id' ? afterUser + 2 : afterUser) || key !== auth + 2) return false;
    const privacy = roleWord(scan, value);
    if (privacy === 'aes') {
      if (!/^(?:128|192|256)$/.test(roleWord(scan, value + 1) ?? '')) return false;
      value += 2;
    } else if (privacy === 'des' || privacy === '3des') value++;
    if (roleWord(scan, value) === 'hex' || roleWord(scan, value) === 'localized-key') value++;
    return !!tokens[value]?.word && roleWord(scan, value) !== 'volatile' &&
      (tokens.length === value + 1 || (tokens.length === value + 2 && roleWord(scan, value + 1) === 'volatile'));
  }
  // A short child has no user ancestry in this reader, even if the generic context says SNMP.
  if (auth !== 6 || roleWord(scan, 1) !== 'system' || roleWord(scan, 2) !== 'security' || roleWord(scan, 3) !== 'user' || roleWord(scan, 5) !== 'snmp') return false;
  if (key !== auth + (roleWord(scan, auth + 1) === 'hash' ? 3 : 2)) return false;
  const privacy = roleWord(scan, value);
  if (privacy === 'none') return tokens.length === value + 1;
  return (privacy === 'des-key' || privacy === 'aes-128-cfb-key') && !!tokens[value + 1]?.word && tokens.length === value + 2;
};

/** The first algorithm's index in the two positional SNMP user grammars. */
const positionalSnmpAuth = (tokens: readonly Token[], first: string): number =>
  first === 'createuser' ? (tokens[1]?.word === '-e' ? 4 : 2) : (tokens[3]?.word === 'group' ? 5 : 3);

/**
 * The word at `j` starts a value of its own (`community <v>`, `auth sha <v>`, `password <v>`): it is read as
 * that value's keyword, never as the value of the word before it. `ike-key` never does: a value may be spelled
 * like it. `valueAfter` is asked on a copy of the scan, with no such test inside it, so the test never recurses.
 */
const startsValue = (scan: LineScan, j: number): boolean => {
  const word = scan.tokens[j]?.word ?? '';
  if (!mayStartSecret(word) || word === 'ike-key') return false;
  const v = valueAfter({ ...scan, extra: [] }, j, true);
  return v >= 0 && v < scan.tokens.length;
};

/**
 * Index of the token where the secret value starts, after the keyword at
 * `i` and its storage words; -1 when `tokens[i]` does not start a secret.
 * `inner`: asked by `startsValue`.
 */
const valueAfter = (scan: LineScan, i: number, inner = false): number => {
  const { tokens, snmp } = scan;
  scan.before = -1;
  scan.also = -1;
  scan.args = [];
  scan.was = [];
  scan.rest = false;
  scan.access = false;
  scan.policy = false;
  scan.key = false;
  scan.sameSpellingSyntax = undefined;
  const word = tokens[i]?.word ?? '';
  const next = tokens[i + 1];
  if (!next) return -1;
  const nextWord = next.word;
  const first = tokens[0]?.word ?? '';
  let from: number;
  let skip: ReadonlySet<string> = SKIP_ALWAYS;
  let storage = true;
  /** The skip words and storage reading of the earlier rules (see `LineScan.extra`); the same unless set. */
  let looseSkip: ReadonlySet<string> | undefined;
  let looseStorage: boolean | undefined;
  /** The skip words `LineScan.before` is read with, when they are not those of the loose reading. */
  let beforeSkip: ReadonlySet<string> | undefined;
  /** The keyword has no value by these rules (a mode word with only an algorithm); it had one before. */
  let none = false;
  /** `LineScan.also`, before it is known that the keyword has a value. */
  let also = -1;
  /** An access word read as the value before these rules, which stays masked (`LineScan.args`); -1 when none. */
  let access = -1;
  /** The community after an index and its name word (`LineScan.args` keeps the index); -1 when none. */
  let named = -1;
  /** An SNMPv3 `auth` or `priv` key after its algorithm: a listed keyword there may be the key. */
  let v3 = false;
  let exact = -1;
  /**
   * A reading 0.19.1 did not have (`ike-key`, `community-name`, the Net-SNMP words, an OSPFv3 IPsec algorithm): it gives
   * way where a word up to its value starts one.
   */
  let fresh = false;
  const topLevel = !scan.nested;
  /** The word starts its statement, also after a Junos `inactive:`, `replace:` or `protect:` annotation. */
  const previous = tokens[i - 1];
  const start = !previous || /^(?:inactive|replace|protect):$/.test(previous.word) ||
    ((word === 'ike-key' || word === 'community-name') && /[{};]/.test(scan.source.charAt(previous.end - 1)));
  // a top-level policy command; NX-OS `password strength-check` also where the line is nested only by a guess
  if (word === 'password' && (topLevel || (scan.guessed && nextWord === PASSWORD_POLICIES[0])) && (i === 0 || (i === 1 && first === 'no')) && isPasswordPolicy(tokens, i)) return -1;
  if (word === 'password' && i === 0) {
    // `line vty 0 4` > `password all`: inside a section the word is the password
    from = i + 1;
    skip = topLevel ? SKIP_AOS_PASSWORD : SKIP_ALWAYS;
    looseSkip = SKIP_AOS_PASSWORD;
    beforeSkip = SKIP_AOS_PASSWORD_BEFORE;
    scan.rest = !topLevel;
  } else if (word === 'pre-shared-key') {
    from = i + 1;
    skip = SKIP_IKE;
  } else if (word === 'psk') {
    // FortiOS `set psk <v>`; not VyOS `authentication psk <name> secret <v>`
    if (tokens[i - 1]?.word !== 'set') return -1;
    from = i + 1;
  } else if (isKeyword(word) || (start && (word === 'ike-key' || isNetSnmpPassphrase(word))) || (word === 'password-encrypt' && tokens[i - 1]?.word === 'config-key')) {
    // IOS `key config-key password-encrypt <v>`: a keyword only there; `ike-key <v>` and Net-SNMP `defPassphrase <v>` only
    // first in their statement, never passed over as a keyword before a value: a value may be spelled like any of them
    from = i + 1;
    fresh = word === 'ike-key' || isNetSnmpPassphrase(word);
  } else if (word === 'key') {
    if (KEY_NOT_SECRET.has(nextWord)) return -1;
    // `key 1` alone opens a key chain entry
    if (i === 0 && tokens.length === 2 && isNumber(nextWord)) return -1;
    from = i + 1;
  } else if (word === 'community' || isCommunityWord(word) || (start && (word === 'community-name' || isNetSnmpCommunity(word)))) {
    // Junos `snmp-community <index>` > `community-name <v>` and Net-SNMP `rocommunity <v>` start their statement
    fresh = word === 'community-name' || isNetSnmpCommunity(word);
    const snmpLine = word !== 'community' || hasSnmpWord(scan);
    // Unknown context: `community "x"` or `community x r|version|authorization ...` (SR OS, Junos)
    const guess = snmp === undefined && word === 'community' && (next.quoted || SNMP_ACCESS.has(tokens[i + 2]?.word ?? ''));
    if (snmp !== true && !snmpLine && !guess) return -1;
    if (ROUTEROS_VERBS.has(nextWord)) return -1; // the value is a `name=` word
    from = i + 1;
    // Only Huawei `snmp-agent community read|write [cipher|simple] <v>` (or `community read <v>` in its
    // `snmp-agent` section) puts words before the community, also after `undo` or `no`
    const lead = first === 'undo' || first === 'no' ? 1 : 0;
    const vrp =
      lead === 0
        ? first === 'snmp-agent' || (i === 0 && snmp === true)
        : word === 'community' && ((i === 1 && snmp === true) || (i === 2 && tokens[1]?.word === 'snmp-agent'));
    // `read|write` is the name when quoted, before an option (`community read acl 2001`, `community read ro`),
    // or alone after `undo`/`no` (`undo snmp-agent community read`). Where the earlier reading took the word
    // after it as the name (`community read view`), that word is a value too (`LineScan.extra`).
    const option = COMMUNITY_OPTIONS.has(tokens[i + 2]?.word ?? '');
    const name = next.quoted || option || (lead === 1 && i + 2 >= tokens.length);
    // After `undo`/`no` the form starts with the access word. Any other word there is the name, as before
    // (`undo snmp-agent community cipher <v>`); the value the form would give is one too (`LineScan.also`).
    const accessFirst = lead === 0 || nextWord === 'read' || nextWord === 'write';
    if (vrp && !name && accessFirst) skip = SKIP_VRP_COMMUNITY;
    else {
      skip = SKIP_NONE;
      storage = false;
      if (vrp && !name) also = skipStorageWords(tokens, from, SKIP_VRP_COMMUNITY, true, false);
    }
    const looseVrp = first === 'snmp-agent' || (i === 0 && snmp === true);
    looseSkip = looseVrp ? SKIP_VRP_COMMUNITY : SKIP_NONE;
    looseStorage = looseVrp;
    // EXOS `configure snmp add|delete community readonly|readwrite <v>`: the community follows the access word,
    // which was read as the value before and stays masked with it. A word there that starts a value of its own
    // (`readonly password <v>`, `readonly encrypted <v>`) is that value's keyword, read as before this rule.
    const verb = tokens[i - 1]?.word;
    if (!inner && (nextWord === 'readonly' || nextWord === 'readwrite') && (verb === 'add' || verb === 'delete') && tokens[i - 2]?.word === 'snmp' && i + 2 < tokens.length && !startsValue(scan, i + 2)) {
      access = i + 1;
      from = i + 2;
    }
    // EXOS `snmpv3 add community [hex] <index> name [hex] <v> user <u>`, Junos `snmp-community <index> community-name
    // <v>`: the community follows the name word; the index, read as the value before, stays one (`LineScan.args`)
    let at = nextWord === 'hex' ? i + 3 : i + 2;
    if (tokens[at]?.word === (word === 'snmp-community' ? 'community-name' : tokens[i - 2]?.word === 'snmpv3' && 'name')) {
      // `name hex <octets>`; in `name hex user <u>` the community is `hex`
      if (tokens[++at]?.word === 'hex' && (tokens[at + 1]?.word ?? 'user') !== 'user') at += 1;
      if (at < tokens.length) named = at;
    }
  } else if (word === 'encrypted') {
    // EXOS `create account admin NAME encrypted <v>`; not PEM armor (`-----BEGIN ENCRYPTED PRIVATE KEY-----`)
    if (i === 5 && roleWord(scan, i) === 'encrypted' && encryptedAuthKey(scan, i + 1)) return -1;
    if (tokens.some((t) => t.word.includes('-----'))) return -1;
    from = i + 1;
  } else if (word === 'auth') {
    if (!isAlgorithm(nextWord)) return -1;
    from = i + 2;
    v3 = true;
    if (encryptedAuthKey(scan, i)) exact = from;
  } else if (word === 'priv' || word === 'privacy') {
    // `priv aes 128 <v>`, EXOS `privacy aes 128 hex <v>`; with no algorithm (DES) when an authentication key
    // comes before it: NX-OS `auth md5 <v> priv <v>`, EXOS `authentication md5 <v> privacy [hex] <v>`. A word
    // there that starts a value of its own is that value's keyword (`priv community <v>`), as without the rule;
    // a keyword spelled like the key (`priv <example-priv-key> localizedkey`) is the key, and the value it
    // would take is one too, as for a keyword where a value starts (`skipStorageWords`).
    // a Net-SNMP spelling (`AES-256-C`) is read as before, as the key: no vendor writes it there, and the algorithm is optional
    if (PRIV_ALGORITHMS.has(nextWord)) {
      from = i + 2;
      v3 = true;
    } else if (hasAuthBefore(tokens, i) && (inner || isSpelledKeyword(nextWord) || isAesC(nextWord) || !startsValue(scan, i + 1))) from = i + 1;
    else return -1;
  } else if (word === 'authentication') {
    if (tokens.some((t) => t.word === 'key-chain' || t.word === 'keychain')) return -1;
    if (FHRP.has(first) || (first === 'ip' && tokens[1]?.word === 'nhrp')) {
      // `standby 1 authentication [text | md5 key-string [7]] <v>`, `ip nhrp authentication <v>`
      from = i + 1;
      skip = SKIP_TEXT;
    } else if (nextWord === 'text') {
      // NX-OS `vrrp 1` > `authentication text <v>`
      from = i + 2;
    } else {
      // EXOS/SR OS SNMPv3 `authentication [hash] sha <v>`, EXOS `authentication md5 <id> <v>`, Junos `authentication md5 1 key <v>`
      let a = i + 1;
      if (tokens[a]?.word === 'hash') a += 1;
      if (!isAlgorithm(tokens[a]?.word ?? '')) return -1;
      from = a + 1;
      v3 = longSnmpAuth(scan, i, from);
      if (isNumber(tokens[from]?.word ?? '') && from + 1 < tokens.length) from += 1;
    }
  } else if (isModeWord(word)) {
    if (MODES_WITHOUT_SECRET.has(nextWord)) return -1;
    // VRP `authentication-mode sha` (end of line) or `authentication-mode md5 privacy-mode des56`: only an algorithm
    const after = tokens[i + 2];
    if (isListedAlgorithm(next) && (after === undefined || (!after.quoted && isModeWord(after.word) && isListedAlgorithm(tokens[i + 3])))) none = true;
    from = i + 1;
  } else if (word === 'passphrase') {
    if (PASSPHRASE_POLICY.has(nextWord)) return -1;
    from = i + 1;
  } else if (isAlgorithm(word) && (first === 'createuser' ? i > 1 : i > 2 && first === 'snmp-server' && tokens[1]?.word === 'user')) {
    // VOSS `snmp-server user U [group G] md5|sha <v> [aes|des <v>]`, any algorithm (`sha256 <v> aes256 <v>`);
    // Net-SNMP `createUser [-e <engine id>] U MD5|SHA|SHA-224…SHA-512 [-l|-m] <v> [DES|AES|AES-128…AES-256 [-l|-m] <v>]`,
    // a localized or master key after `-l` or `-m`. A Net-SNMP spelling (`AES-256-C`) names the algorithm only in its slot,
    // right after the authentication key (`SHA [-l] <v> AES-256-C`); anywhere else it is a key, read as before
    const lm = (k: number): boolean => /^-[lm]$/.test(tokens[k]?.word ?? '');
    if (isAesC(word) && !(lm(i - 2) ? isAlgorithm(tokens[i - 3]?.word ?? '') : !lm(i - 1) && isAlgorithm(tokens[i - 2]?.word ?? ''))) return -1;
    from = nextWord === '-l' || nextWord === '-m' ? i + 2 : i + 1;
    const privacy = tokens[from + 1];
    if (i === positionalSnmpAuth(tokens, first) && (AUTH_ALGORITHMS.has(word) || /^sha-?(?:1|224|256|384|512)$/.test(word)) && isNumber(tokens[from]?.word ?? '') && privacy && !privacy.quoted && PRIV_ALGORITHMS.has(privacy.word) && tokens[from + 2]) exact = from;
  } else if (word === 'md5' && (i === 0 || isNumber(tokens[i - 1]?.word ?? ''))) {
    // `message-digest-key 1 md5 <v>`, `authentication-key 1 md5 <v>`, SR OS MD-CLI `md5 <v>` (first word)
    from = i + 1;
  } else if ((isAlgorithm(word) || (word === 'aes-cbc' && tokens[i - 1]?.word === 'esp')) && tokens.some((t, j) => j < i - 1 && t.word === 'spi' && tokens[j - 1]?.word === 'ipsec')) {
    // OSPFv3 `authentication ipsec spi <n> sha1 [7] <v>`, `encryption ipsec spi <n> esp aes-cbc|3des|des [<size>] [7] <v>
    // sha1 [7] <v>` (`esp null sha1 <v>`), after `ipv6 ospf`, `ospfv3 [<process>]` or `area <a>`
    from = i + 1;
    fresh = true;
    exact = numericEspKey(tokens, i);
  } else {
    return -1;
  }
  // an algorithm only its Net-SNMP spelling names (`auth AES-256-C <v>`, `createUser … AES192C <v>`) is a new reading too
  fresh ||= tokens.slice(i, from).some((t) => isAesC(t.word));
  // the number before such a spelling was read as a value, and stays one, never a key number (`SHA 500 AES-256-C <v>`)
  if (isAesC(word) && isNumber(tokens[i - 1]?.word ?? '')) scan.args.push(i - 1);
  // A policy word with one plain word after it, ending the line, is no value: that word is (NX-OS `[no] password
  // strength-check <v>`, IOS `ip bgp-community new-format <v>`; the commands take none), where the policy command is
  // read (a line password inside a section is all secret). Alone, or with other words after it, it reads as before.
  if (!next.quoted && i + 3 === tokens.length && isPlainWord(tokens[i + 2]?.word ?? '') && (word === 'password' ? nextWord === PASSWORD_POLICIES[0] && (topLevel || scan.guessed) && (i === 0 || (i === 1 && first === 'no')) : word === 'bgp-community' && nextWord === 'new-format' && tokens[i - 1]?.word === 'ip')) {
    from = i + 2;
    scan.policy = true;
  }
  const loose = skipStorageWords(tokens, from, looseSkip ?? skip, looseStorage ?? storage, true);
  scan.before = beforeSkip ? skipStorageWords(tokens, from, beforeSkip, looseStorage ?? storage, true) : loose;
  if (none) return -1;
  // The value read past type, key-id and marker words (`skipStorageWords`, `keyword`); the value and key read
  // without them (`rel`) stay values (`LineScan.args`). A line password starts at the earlier of the two.
  let v = exact >= 0 ? exact : skipStorageWords(tokens, from, skip, storage, false, word);
  const rel = skipStorageWords(tokens, from, skip, storage, false);
  /** The word at `k` starts a value of its own; a word spelled like a keyword only where the word after it does too. */
  const ownValue = (k: number): boolean => startsValue(scan, k) && (!isSpelledKeyword(tokens[k]?.word ?? '') || startsValue(scan, k + 1));
  if (fresh && !inner) {
    for (let k = from; k <= v; k++) {
      if (ownValue(k)) {
        // read as 0.19.1 reads it: no value here, so that word keeps its own (`ike-key 7 snmp-community <v>`)
        scan.before = -1;
        return -1;
      }
    }
  }
  if (scan.rest && rel < v) v = rel;
  // a value spelled like a keyword (`rocommunity example-auth-key [7|hex] <w>`) was read before as that keyword: what that
  // reading takes stays a value (`LineScan.was`)
  if (fresh && !inner && v >= 0 && isSpelledKeyword(tokens[v]?.word ?? '')) {
    const was: LineScan = { ...scan, extra: [] };
    const w = valueAfter(was, v, true);
    for (const m of [w, was.also, ...was.args, ...was.extra]) if (m > v && m < tokens.length) scan.was.push(m);
  }
  if (named >= 0 && !inner && !ownValue(named)) {
    // the community was read as a word after the index: shown as a default name only where it reads as an option word
    v = named;
    scan.access = true;
  }
  // SNMPv3 `auth|priv <algorithm> <listed keyword> <word>`: the keyword is the key where the word after it starts a
  // value of its own (`auth md5 secret priv des <v>`); the value read before stays one (`LineScan.args`)
  if (v3 && !inner) {
    let k = from;
    for (let w = tokens[k]?.word ?? ''; k < v && (STORAGE_WORDS.has(w) || !(isKeyword(w) || SKIP_ALWAYS.has(w))); w = tokens[++k]?.word ?? '');
    if (k < v && !STORAGE_WORDS.has(tokens[k + 1]?.word ?? '') && startsValue(scan, k + 1)) {
      v = k;
      scan.key = true;
    }
  }
  if (!inner && word === 'auth' && exact === from) {
    scan.key = true;
    if (i === 6) scan.sameSpellingSyntax = tokens[5];
  }
  if (!inner && v3 && word === 'priv' && tokens[v]?.word === 'priv' && roleWord(scan, i) === 'priv' && PRIV_ALGORITHMS.has(roleWord(scan, i + 1) ?? '') &&
    (shortSnmpAuth(scan, i - 3) || (/^(?:clear|encrypted|hex)$/.test(roleWord(scan, i - 2) ?? '') && shortSnmpAuth(scan, i - 4)))) {
    scan.key = true;
    const privacy = tokens[i];
    if (privacy && !privacy.quoted) scan.sameSpellingSyntax = privacy;
  }
  if (also < 0) {
    also = keyAfterValue(tokens, v, word, inner ? undefined : scan);
    // a key number read as the value before stays a secret, never a key number to keep (`SecretSpan.earlier`)
    if (also > v && isNumber(tokens[v]?.word ?? '')) scan.args.push(v);
    for (const m of [rel, keyAfterValue(tokens, rel)]) if (m >= 0 && m < tokens.length && m !== v) scan.args.push(m);
  }
  if (v >= 0 && loose > v) scan.extra.push(loose);
  // The value as it was read before, where the loose reading passes over it (`password manager manager all <v>`)
  if (v >= 0 && scan.before > v && scan.before !== loose) scan.extra.push(scan.before);
  if (v >= 0 && also > v) scan.also = also;
  if (scan.before >= 0) for (let k = scan.before + 2; k < v; k++) if (SKIP_PAIRS.has(tokens[k - 1]?.word ?? '')) scan.args.push(k);
  if (access >= 0 && v >= 0) {
    scan.args.push(access);
    scan.access = true;
  }
  // `priv` or `privacy` that starts a value of its own is that value's keyword, never a value read before
  // (`auth md5 <example-auth-key> priv des <v>`), so it is shown as syntax
  if (!inner) {
    const kept = (m: number): boolean => !/^priv(?:acy)?$/.test(tokens[m]?.word ?? '') || !startsValue(scan, m);
    scan.extra = scan.extra.filter(kept);
    scan.args = scan.args.filter(kept);
  }
  return v;
};

/** A key number sits before a storage word, an algorithm or another keyword (`1 md5 <v>`, `1 7 <v>`, `1 key-string <v>`). */
const isKeyNumberBefore = (next: string): boolean => STORAGE_WORDS.has(next) || isKeyword(next) || SKIP_ALWAYS.has(next) || next === 'type';

/**
 * Skips storage words, chained keywords (`pre-shared-key key <v>`,
 * `auth-pass plaintext <v>`), `level <n>`, `user-name <x>`, the skip words
 * of the keyword and a key number before an algorithm, while a value still
 * follows. A skip word of the keyword's own (`manager`, `read`) counts only
 * right after the keyword and never quoted: after it, the same word is the
 * value (`password manager manager`, `community read read acl 2001`). -1 when
 * the keyword is followed by one skip word only (`password manager`, which
 * prompts for the password). A keyword by its spelling only stops it there: the
 * value may be spelled like one (`auth md5 <example-auth-key> priv <v>`,
 * `isSpelledKeyword`). `loose`: the earlier reading, where a skip word counts at
 * any position, quoted or not, and such a keyword is passed over as a chained
 * one; what it reads further on is a value too (`LineScan.extra`).
 * `keyword` (the value's keyword, read with the type words): `key-id <n>` is passed
 * over unless a keyword follows it (VyOS `key-id 1 md5-key <v>`), a key format after
 * an algorithm (`md5 usual plain <v>`) and `text`/`clear` after a `-password` keyword
 * (`lsp-password text clear <v>`) as storage words, and a number right after a type
 * number (`password 3 <digits> cipher <v>`) is the value, never a key number.
 */
const skipStorageWords = (tokens: readonly Token[], from: number, skip: ReadonlySet<string>, storage: boolean, loose: boolean, keyword?: string): number => {
  let v = from;
  for (;;) {
    const token = tokens[v];
    if (token === undefined) return v;
    const w = token.word;
    const rest = tokens.length - v;
    const ownSkip = (loose || (v === from && !token.quoted)) && skip.has(w) && !SKIP_ALWAYS.has(w);
    if (rest === 1 && ownSkip) return -1;
    if (!storage) return v;
    const previous = tokens[v - 1]?.word ?? '';
    if (rest >= 3 && SKIP_PAIRS.has(w) && ((w !== 'level' && w !== 'key-id') || isNumber(tokens[v + 1]?.word ?? '')) && (w !== 'key-id' || (keyword && !isKeyword(tokens[v + 2]?.word ?? '')))) {
      v += 2;
    } else if (rest >= 2 && tokens[v + 1]?.word !== '' && (STORAGE_WORDS.has(w) || (isKeyword(w) && (loose || !isSpelledKeyword(w))) || ownSkip || ((loose || !token.quoted) && SKIP_ALWAYS.has(w)) || (keyword && (KEY_FORMATS.has(w) ? isAlgorithm(previous) : keyword.endsWith('-password') && PASSWORD_TYPE_WORDS.has(w))))) {
      v += 1;
    } else if (rest >= 3 && isNumber(w) && isKeyNumberBefore(tokens[v + 1]?.word ?? '') && !(keyword && /^[03-9]$/.test(previous))) {
      v += 1;
    } else {
      return v;
    }
  }
};

/** Value of `snmp-server host <h> [vrf X] [traps] [version 2c] <community>`; -1 when none. */
const snmpHostValue = (tokens: readonly Token[]): number => {
  const first = tokens[0]?.word ?? '';
  if (!isSnmpWord(first) || tokens[1]?.word !== 'host' || tokens.length < 4) return -1;
  let v = 3;
  for (;;) {
    const w = tokens[v]?.word;
    if (w === undefined) return -1;
    if (SNMP_HOST_NO_SECRET.has(w)) return -1;
    if (SNMP_HOST_OPTIONS.has(w)) v += 2;
    else if (SNMP_HOST_FLAGS.has(w)) v += 1;
    else return v;
  }
};

const startsHashComment = (line: string, token: Token): boolean => !token.quoted && line.charCodeAt(token.start) === 35;

/** The documented community slot of a complete com2sec directive. */
const com2secCommunity = (line: string, tokens: readonly Token[]): number => {
  const first = tokens[0]?.word;
  if (first !== 'com2sec' && first !== 'com2sec6' && first !== 'com2secunix') return -1;
  const option = tokens[1];
  const context = option && line.slice(option.start, option.end).replace(/^["']|["']$/g, '') === '-Cn';
  const slot = context ? 5 : 3;
  return tokens[slot] && !tokens.slice(1, slot + 1).some((t) => startsHashComment(line, t)) ? slot : -1;
};

/** The optional community of a Net-SNMP notification sink, after the destination. */
const sinkCommunity = (line: string, tokens: readonly Token[]): number => {
  const first = tokens[0]?.word;
  if (first !== 'trapsink' && first !== 'trap2sink' && first !== 'informsink') return -1;
  let host = 1;
  let option = tokens[host];
  while (option && !option.quoted && option.word.startsWith('-')) {
    const hasArgument = /^-(?:name|tag|profile|s)$/.test(line.slice(option.start, option.end));
    host += hasArgument ? 2 : 1;
    option = tokens[host];
  }
  const candidate = tokens[host + 1];
  return option && candidate && !startsHashComment(line, option) && !startsHashComment(line, candidate) ? host + 1 : -1;
};

/** Length of a case-sensitive Net-SNMP credential option prefix. */
const trapCredentialPrefix = (text: string, start: number, end: number): number => {
  if (start + 1 >= end || text.charCodeAt(start) !== 45) return 0;
  switch (text[start + 1]) {
    case 'A':
    case 'X':
    case 'c':
      return 2;
    case '3':
      return start + 2 < end && /[mMkK]/.test(text[start + 2] ?? '') ? 3 : 0;
    default:
      return 0;
  }
};

/** Non-credential options whose argument may occupy a separate Net-SNMP word. */
const TRAP_OPTION_WITH_ARGUMENT = /^-(?:[3CDEILMOPTYZaelmnprstuvx]|3[EZaelnux]=?\s*)$/;
const TRAP_METADATA = /^-(?:name|tag|profile)$/;
const NET_SNMP_DIRECTIVE = /^\s*(trapsess|com2sec(?:6|unix)?|trap2?sink|informsink)(?:\s|$)/i;
const COMMENTED_HEAD = /^(#|\/\*)[ \t]*([a-z][\da-z-]*)(?=[ \t])/i;

/**
 * Lines whose value is positional: ArubaOS `mgmt-user <name> <role> <hash>`,
 * `localip|masterip <ip> ... ipsec <psk>`, EXOS `create account <level> <user> <pw>`
 * and `create netlogin local-user <user> <pw>`, and the community of Net-SNMP `com2sec`.
 */
const positionalValue = (tokens: readonly Token[]): number => {
  const first = tokens[0]?.word ?? '';
  if (first === 'mgmt-user' && tokens.length >= 4) return 3;
  if (first === 'localip' || first === 'masterip') {
    const at = tokens.findIndex((t, i) => i >= 2 && t.word === 'ipsec');
    return at > 0 && at + 1 < tokens.length ? at + 1 : -1;
  }
  // Net-SNMP `com2sec [-Cn <context>] <name> <source> <community>`
  if (first.startsWith('com2sec') && tokens.length >= 4) return tokens.length - 1;
  if (first === 'create') {
    const second = tokens[1]?.word;
    if (second === 'account' && tokens.length >= 5 && tokens[4]?.word !== 'encrypted') return 4;
    if (second === 'netlogin' && tokens[2]?.word === 'local-user' && tokens.length >= 5 && !NETLOGIN_OPTIONS.has(tokens[4]?.word ?? '')) return 4;
  }
  return -1;
};

/**
 * The words of a section header (`tokenize`) as `isBareKeyword` reads them: none for one without a secret hint
 * outside SNMP, since every secret keyword, `key` and `community` hold one. A quote or a character outside ASCII
 * may hide a hint from the text (`pa"ss"word`, a Kelvin sign before `ey`), so such a header is split anyway.
 */
export const headerWords = (text: string, snmp: boolean): Token[] => (snmp || SECRET_HINT.test(text) || /["'\x80-\uffff]/.test(text) ? tokenize(text) : []);

/** A statement that is only a secret keyword (`secret`, `community` in SNMP), whose value sits below it; `words`: its `headerWords`. */
export const isBareKeyword = (text: string, snmp: boolean, words = headerWords(text, snmp)): boolean => {
  const word = words[0]?.word ?? '';
  return words.length === 1 && (isKeyword(word) || word === 'key' || (snmp && word === 'community'));
};

/** A word that is no keyword, type, marker or skip word: read as a value after a policy word (`valueAfter`). */
const isPlainWord = (w: string): boolean => !mayStartSecret(w) && !STORAGE_WORDS.has(w) && !SKIP_AOS_PASSWORD.has(w) && !PASSWORD_TYPE_WORDS.has(w) && w !== 'hex';

/** A word `valueAfter` may accept (a cheap test before it): an OSPFv3 IPsec `aes-cbc` cipher too. */
const mayStartSecret = (word: string): boolean => SECRET_HINT.test(word) || isAlgorithm(word) || word === 'aes-cbc';

/** `name=` names an SNMP community: in an SNMP section, or on a RouterOS `/snmp community add|set` line. */
const snmpCommunity = (tokens: readonly Token[], snmp: boolean | undefined): boolean =>
  snmp === true || tokens.some((t, i) => t.word === 'community' && isSnmpWord(tokens[i - 1]?.word ?? ''));

/** Where a secret value starts in a line. */
export interface ValueStart {
  /** Offset in the line. */
  at: number;
  /** Index of the token holding it. */
  token: number;
  /** A `name=value` setting: the value is one word, the next words are other settings. */
  setting: boolean;
  /** The value is an SNMP community. */
  community?: boolean;
  /**
   * The value is a default community name (`public`, `private`): that word alone is shown; every other
   * word of the line is masked as for any other value.
   */
  shown?: boolean;
  /**
   * The value is there so that no line is masked less than before these rules: the earlier reading's
   * value, a word of a line password. A number there is a secret, not a key number (`SecretSpan.earlier`).
   */
  earlier?: boolean;
  /** The value is a word of a line password (`LineScan.rest`): every piece of it is masked, however short or keyword-like. */
  word?: boolean;
  /** Where the same spelling is syntax, kept at its original offset in the word projection. */
  sameSpellingSyntax?: Token;
  /** A one-word option in the older trapsess reading, which keeps its loose tail when the value is ambiguous. */
  single?: boolean;
  /**
   * The word is a policy word with the value after it (`password strength-check <v>`): it has no span, and the
   * text projection masks from it, as before.
   */
  policy?: boolean;
}

/** The operand of the EOS custom password encryption command beginning at token i. @internal */
export const eosCustomPasswordKey = (tokens: readonly Token[], i: number): Token | undefined =>
  tokens[i]?.word === 'password' && tokens[i + 1]?.word === 'encryption-key' &&
    tokens[i + 2]?.word === 'common' && tokens[i + 3]?.word === 'custom' ? tokens[i + 4] : undefined;

/**
 * Every secret value of a line, in line order: the value of each secret
 * keyword (`snmp-server user U auth sha <v> priv aes <v>` has two).
 */
export const findValues = (line: string, context: SecretLineContext, firstOnly = false, everyQuote = false, read?: Token[], rawRoles = true): { tokens: Token[]; values: ValueStart[] } => {
  const none = { tokens: [], values: [] };
  if (context.snmp !== true && !SECRET_HINT.test(line)) return none;
  // `read`: the line already split by `tokenize`
  const tokens = read ?? (everyQuote ? tokenizeOpeningEveryQuote(line) : tokenize(line));
  if (tokens.length === 0) return none;
  const scan: LineScan = { tokens, source: line, roleText: rawRoles ? line : undefined, snmp: context.snmp, nested: context.nested ?? /^\s/.test(line), guessed: context.guessed, extra: [], also: -1, args: [], was: [], rest: false, before: -1, access: false, sameSpellingSyntax: undefined };
  const values: ValueStart[] = [];
  /**
   * A community value (from `at` to the end of its token) that is a default name, and not the index of a
   * community whose string follows (EXOS `snmpv3 add community <index> name <v>`, Junos
   * `snmp-community <index> community-name <v>`).
   */
  const isShown = (community: boolean, token: number, at: number, keyword: string): boolean =>
    community &&
    context.whole !== true &&
    (keyword !== 'snmp-community' || tokens[token - 1]?.word === 'community-name') &&
    isDefaultCommunity(line.slice(at, tokens[token]?.end ?? at)) &&
    !tokens.some((t, k) => k > token && !t.quoted && (t.word === 'name' || t.word === 'community-name'));
  const add = (at: number, token: number, setting: boolean, community: boolean, keyword = '', mayShow = true, earlier = !mayShow): ValueStart => {
    const value: ValueStart = { at, token, setting, community };
    if (earlier) value.earlier = true;
    if (mayShow && isShown(community, token, at, keyword)) value.shown = true;
    values.push(value);
    return value;
  };
  const host = snmpHostValue(tokens);
  const first = tokens[0]?.word ?? '';
  // A trailing NX-OS storage type can make a keyword-shaped NTP key look like a modifier.
  // Keep the positional key in addition to any value found by the generic reading.
  if (first === 'ntp' && tokens[1]?.word === 'authentication-key' && tokens[3]?.word === 'md5' &&
      tokens[4] && (tokens.length === 5 || (tokens.length === 6 && /^[07]$/.test(tokens[5]?.word ?? '')))) add(tokens[4].start, 4, false, false, '', false).word = true;
  // Preserve the positional reading even if the value itself looks like a
  // storage type, a keyword or a key ID. Generic readings still apply.
  let credential = -1;
  if (first === 'crypto' && tokens[1]?.word === 'isakmp' && tokens[2]?.word === 'key') {
    const typed = /^[06]$/.test(tokens[3]?.word ?? '') && /^(?:address|hostname)$/.test(tokens[5]?.word ?? '');
    // A peer name can itself spell a trailer. Preserve both possible credentials.
    if (typed && tokens[4]) add(tokens[4].start, 4, false, false, '', false).word = true;
    if (/^(?:address|hostname)$/.test(tokens[4]?.word ?? '')) credential = 3;
  } else if (first === 'pre-shared-key' && /^(?:address|hostname)$/.test(tokens[1]?.word ?? '')) {
    const at = tokens[3]?.word === 'key' ? 4 : tokens[4]?.word === 'key' ? 5 : -1;
    if (at > 0) credential = tokens[at + 1] && /^[06]$/.test(tokens[at]?.word ?? '') ? at + 1 : at;
  } else if (first === 'user' && tokens[2]?.word === 'group' && tokens[4]?.word === 'password' &&
      tokens[5]?.word === 'ciphertext') credential = 6;
  // AOS-Switch quotes the value in both plain and encrypted exports.
  // Even a single digit or a keyword in this position is a credential.
  if ((first === 'key-string' || first === 'encrypted-key') && tokens[1]?.quoted) credential = 1;
  if (first === 'aaa' && tokens[1]?.word === 'port-access' && tokens[2]?.word === 'supplicant' &&
      tokens[4]?.word === 'identity' && /^(?:encrypted-)?secret$/.test(tokens[6]?.word ?? '') &&
      tokens[7]?.quoted) credential = 7;
  const operand = tokens[credential];
  if (operand) add(operand.start, credential, false, false, '', false).word = true;
  // On AOS-Switch even a quoted storage word can be the authentication
  // or privacy password. Preserve both slots alongside generic readings.
  if (first === 'snmpv3' && tokens[1]?.word === 'user' && tokens[3]?.word === 'auth' &&
      tokens[4]?.word === 'sha' && tokens[5]?.quoted && tokens[6]?.word === 'priv' &&
      tokens[7]?.word === 'aes' && tokens[8]?.quoted) {
    add(tokens[5].start, 5, false, false, '', false).word = true;
    add(tokens[8].start, 8, false, false, '', false).word = true;
  }
  if (first === 'snmp-server') {
    const slot = tokens[1]?.word === 'community' && (tokens.length === 3 || tokens[3]?.word === 'operator') ? 2
      : tokens[1]?.word !== 'host' ? -1
      : tokens[3]?.word === 'community' && tokens[5]?.word === 'trap-level' ? 4
      : tokens[3]?.word === 'trap' && tokens[4]?.word === 'version' &&
        tokens[5]?.word === 'v2c' && tokens[6]?.word === 'community' ? 7 : -1;
    const name = tokens[slot];
    // The alternate quote reading can join an apostrophe and the access
    // mode to the name. Keep ordinary operands and genuinely quoted names.
    if (name && (!everyQuote || name.quoted || !/\s/.test(name.word))) {
      add(name.start, slot, false, true, 'community', true, true).word = true;
    }
  }
  const fixed = [host, positionalValue(tokens)].filter((v) => v >= 0);
  for (const v of fixed) add(tokens[v]?.start ?? 0, v, false, v === host || first.startsWith('com2sec'));

  // This legacy reading has its own ambiguity anchor. Precise Net-SNMP slots are combined after it.
  if (first === 'trapsess') {
    for (const [k, t] of tokens.entries()) {
      const option = line.slice(t.start, t.end);
      if (k + 1 < tokens.length && /^-[AXc]$/.test(option)) {
        const v = add(tokens[k + 1]?.start ?? 0, k + 1, false, option === '-c');
        v.single = true;
      }
    }
  }
  let community: boolean | undefined;
  // Scanning goes on after a keyword's value. Where the value started earlier before these rules (`password
  // all <keyword> <v>`, `undo snmp-agent community read <keyword> <v>`), scanning went on from there, and a
  // keyword it then read is still read: a word is passed over only when both ways of scanning pass over it.
  // A value found only that way is there to be masked: it is never shown as a default name.
  /** The next word to read after the value found by these rules, and after the value as it was read before. */
  let next = 0;
  let nextBefore = 0;
  let eosCustomKey = -1;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) break;
    // Only the first value is wanted: a keyword from here on has its value further on
    if (firstOnly && values.some((v) => v.token < i)) break;
    const now = i >= next;
    const before = i >= nextBefore;
    if (!now && !before) continue;
    if (fixed.includes(i)) continue;
    // MikroTik and similar `name=value` words: `password=<v>`, `wpa2-pre-shared-key=<v>`
    const eq = token.word.indexOf('=');
    if (eq > 0 && !token.quoted) {
      const name = token.word.slice(0, eq);
      const isCommunity = name === 'community' || name === 'name' ? (community ??= snmpCommunity(tokens, scan.snmp)) : isCommunityWord(name);
      if (isCommunity || isSecretSetting(name)) {
        const at = line.indexOf('=', token.start) + 1;
        if (at > 0 && at < token.end) add(at, i, true, isCommunity, '', now);
      }
      continue;
    }
    if (scan.snmp === true && token.word === 'name' && tokens[i - 1]?.word === 'set' && tokens[i + 1]) {
      // FortiGate `config system snmp community` > `edit 1` > `set name "public"`
      add(tokens[i + 1]?.start ?? 0, i + 1, false, true, '', now);
      if (now) next = i + 2;
      if (before) nextBefore = i + 2;
      continue;
    }
    if (!mayStartSecret(token.word)) continue;
    scan.extra = [];
    const v = valueAfter(scan, i);
    if (v >= 0 && v < tokens.length) {
      // `valueAfter` reads `community` and `...-community` words as SNMP communities only (never as keywords)
      const isCommunityKeyword = token.word === 'community' || token.word === 'community-name' || isCommunityWord(token.word) || isNetSnmpCommunity(token.word);
      const named = tokens[v];
      // after an access or policy word that was the value before, the value was a word after it: shown as a
      // default name only where it reads as an option word (`public`, not `Public`)
      const asBefore = !(scan.access || scan.policy) || OPTION_WORD.test(line.slice(named?.start ?? 0, named?.end ?? 0).replace(/^["']|["';{]+$/g, ''));
      add(named?.start ?? 0, v, false, isCommunityKeyword, token.word, now && asBefore);
      const first = values[values.length - 1];
      if (scan.rest && first) {
        first.word = true;
        first.earlier = true;
      }
      if (scan.key && first) first.word = true;
      // An adjacent legacy value keeps its classification when the added operand also names that value.
      if (first && i === eosCustomKey && v === i + 1) first.earlier = true;
      if (scan.sameSpellingSyntax && first) first.sameSpellingSyntax = scan.sameSpellingSyntax;
      // The earlier reading's value (`LineScan.extra`)
      for (const m of scan.extra) if (m > v && m < tokens.length) add(tokens[m]?.start ?? 0, m, false, isCommunityKeyword, token.word, now, true);
      if (scan.also < tokens.length && scan.also > v) add(tokens[scan.also]?.start ?? 0, scan.also, false, isCommunityKeyword, token.word, false);
      for (const m of scan.args) add(tokens[m]?.start ?? 0, m, false, isCommunityKeyword, token.word, false);
      // EOS takes a key after these words. Keep earlier claims and read later keywords as before.
      const key = eosCustomPasswordKey(tokens, i);
      if (key) {
        eosCustomKey = i + 4;
        add(key.start, eosCustomKey, false, false, '', false).word = true;
      }
      for (const m of scan.was) add(tokens[m]?.start ?? 0, m, false, false, token.word, false);
      // A line password: every word behind its first is part of it, never a community, an option or a key number
      if (scan.rest) {
        // from a storage word in front of it on, when that word stands in the password again (`password secret manager secret`)
        const inValue = new Set<string>();
        for (let m = v; m < tokens.length; m++) inValue.add(tokens[m]?.word ?? '');
        let from = i + 1;
        while (from < v && !inValue.has(tokens[from]?.word ?? '')) from++;
        for (let m = from; m < tokens.length; m++) {
          if (m === v) continue;
          add(tokens[m]?.start ?? 0, m, false, false, token.word, false);
          const last = values[values.length - 1];
          if (last) last.word = true;
        }
      }
      // The policy word before the value; a word of a line password there is read first (`byToken`)
      if (scan.policy) values.push({ at: tokens[i + 1]?.start ?? 0, token: i + 1, setting: false, policy: true });
      // Behind the name the VRP form would give, where the reading that took it as the name went on
      if (now) next = Math.max(v, scan.also) + 1;
    }
    if (before && scan.before >= 0 && scan.before < tokens.length) nextBefore = scan.before + 1;
  }
  // Where another reading takes the same word as a password or key (`mgmt-user admin trap-community public`,
  // ` password manager user-name community "public"`), that reading wins: the word is not a community, so it
  // is never shown as a default name
  const secretTokens = new Set(values.filter((v) => !v.community).map((v) => v.token));
  if (secretTokens.size > 0 && values.some((v) => v.community && secretTokens.has(v.token))) {
    const kept = values.filter((v) => !(v.community && secretTokens.has(v.token)));
    values.length = 0;
    values.push(...kept);
  }
  // Two community readings of one word (`snmp-server host snmp-community public`: the host's community and the
  // index of `snmp-community`): the word is shown only when every reading shows it, so all paths agree
  if (values.some((v) => v.shown)) {
    const masked = new Set(values.filter((v) => !v.shown).map((v) => v.token));
    if (masked.size > 0) for (const v of values) if (v.shown && masked.has(v.token)) delete v.shown;
  }
  // A word with such a reading is a secret in each of its readings
  if (values.some((v) => v.earlier)) {
    const earlier = new Set(values.filter((v) => v.earlier).map((v) => v.token));
    const words = new Set(values.filter((v) => v.word).map((v) => v.token));
    for (const v of values) {
      if (earlier.has(v.token)) v.earlier = true;
      if (words.has(v.token)) v.word = true;
    }
  }
  // a Net-SNMP line has no key number: a number in a value is the secret
  if (first === 'trapsess' || first.startsWith('com2sec')) for (const v of values) v.earlier = true;
  values.sort((a, b) => a.at - b.at);
  return { tokens, values };
};

/**
 * The values of a line by their token. Where a token has two readings (a whole word after a keyword and
 * the value of its own `name=`), the one that starts first stands, so the whole word is masked.
 */
const byToken = (values: readonly ValueStart[]): Map<number, ValueStart> => {
  const starts = new Map<number, ValueStart>();
  for (const v of values) if (!starts.has(v.token)) starts.set(v.token, v);
  return starts;
};

/** An XML element name that holds a secret as its text (`phash`, `key`, `passphrase`, a community element), whatever the text. */
export const isXmlSecretName = (name: string): boolean => {
  const w = asciiLower(name);
  return isKeyword(w) || w === 'key' || w === 'passphrase' || w === 'community' || isCommunityWord(w);
};

/** An XML element whose text is a secret: not a community element holding a default community (`<snmp-community-string>public</...>`). */
export const isXmlSecret = (name: string, text: string): boolean => {
  if (!isXmlSecretName(name)) return false;
  const w = asciiLower(name);
  return !((w === 'community' || isCommunityWord(w)) && isDefaultCommunity(text.trim()));
};

/** Trims XML text edges in the proved password payload, leaving source syntax outside the range. @internal */
export const xmlPasswordOpener = (source: string, start: number, end: number): XmlPasswordOpener | undefined => {
  while (start < end && isAsciiSpace(source.charCodeAt(start))) start++;
  while (end > start && isAsciiSpace(source.charCodeAt(end - 1))) end--;
  return end > start && isXmlSecret('password', source.slice(start, end)) ? { source, start, end } : undefined;
};

/**
 * Pieces never masked as secret values: the keywords themselves and
 * placeholders left by a sanitiser (`cak "secret"; ## SECRET-DATA`,
 * `<removed>`), which would otherwise mask every "secret" in a message.
 */
const isNotSecretPiece = (piece: string): boolean =>
  isKeyword(piece) ||
  ['key', 'community', 'passphrase', 'auth', 'priv', 'redacted', 'removed', 'hidden', 'sanitized', 'sanitised'].includes(piece) ||
  /^(?:x{3,}|\*+)$/.test(piece);

/** The value's quoting is unclear (an escaped or unbalanced quote, a `;`, `{` or `#` inside it): every word is secret. */
const isAmbiguousValue = (value: string): boolean => {
  const inner = value.replace(/[\s;{]+$/, '');
  return (
    inner.includes('\\') ||
    (inner.match(/"/g) ?? []).length % 2 === 1 ||
    (inner.match(/'/g) ?? []).length % 2 === 1 ||
    /[;{}#]/.test(inner.replace(/"[^"]*"|'[^']*'/g, ''))
  );
};

/**
 * Adds the pieces of `text` that are long enough to be masked. A storage
 * word (`simple`, `cipher`) counts only as the first word of a value, where
 * nothing followed it (`enable password simple`); so does a word spelled like
 * a keyword that is not a listed one (`my-secret`).
 */
export const addPieces = (text: string, into: Set<string>, value: boolean, every = false): void => {
  addPiecesOf(text, into, value, every);
  // a parameter is the word without the quotes that open or close a string (`C-"x y"` prints `C-x y`)
  if (text.includes('"') || text.includes("'")) addPiecesOf(text.replace(/["']/g, ''), into, value, every);
};

/** `addPieces` of `text` as it is. */
const addPiecesOf = (text: string, into: Set<string>, value: boolean, every: boolean): void => {
  for (const p of text.split(PIECE_SPLIT)) {
    const piece = asciiLower(p);
    if (every) {
      // a word of a line password: masked whatever it looks like
      if (piece !== '') into.add(piece);
      continue;
    }
    if (piece.length < MIN_PIECE || into.has(piece) || (isNumber(piece) && piece.length < MIN_NUMBER_PIECE)) continue;
    // a value spelled like a keyword (`example-auth-key`, `my-secret`) is a secret where a value starts
    if ((isNotSecretPiece(piece) && !(value && isSpelledKeyword(piece))) || (!value && STORAGE_WORDS.has(piece))) continue;
    into.add(piece);
  }
};

/** What a secret span holds. */
export type SecretSpanKind = 'value' | 'community' | 'blob' | 'url-password' | 'xml';

/**
 * Offsets in `line`; the span excludes surrounding quotes, a trailing `;` or `{`, and a `name=` prefix.
 * Kind: 'url-password' and 'xml' by where the value was found; else 'blob' when the value matches one of
 * BLOBS (the storage word such as `7` or `ENC` stays outside the span); else 'community' for an SNMP
 * community; else 'value'.
 */
export interface SecretSpan {
  start: number;
  end: number;
  kind: SecretSpanKind;
  /**
   * The span is a word of a line password, or the value of a keyword as it was read before the current
   * rules: a small number there is the secret, not a key number.
   */
  earlier?: true;
  /** The span is a word of a line password: every piece of it is secret, however short or keyword-like. */
  word?: true;
  /**
   * The span is a word after a value, not where a value starts: a storage word in it (`cipher`, `simple`)
   * is not a secret piece of a message.
   */
  later?: true;
  /**
   * The span is a piece of a line that is all part of another secret's value (`SecretLineContext.whole`):
   * the line's words count whole for the pieces of a message, also as they read with their quotes removed.
   */
  whole?: true;
  /**
   * The span is a value standing as a word of its own right after a storage word that is not an algorithm
   * (`key-string 7 <v>`, `set password ENC <v>`; not `md5 1`, a key number): a rule may echo it alone, so
   * every piece of it counts however short it is (`addLonePieces`).
   */
  lone?: true;
  /**
   * The end of what the word projection also hides beyond `end`: the Junos `## SECRET-DATA` marker
   * behind a value (its words, not `##`), the closing tag a blob pattern runs over (`$1$...</phash>`).
   * Not part of the secret, so the span stops at `end`.
   */
  tail?: number;
}

/** Coordinates for the word projection, outside the public span object. */
const syntaxBySpan = new WeakMap<SecretSpan, readonly [start: number, end: number]>();

/** Where a credential's spelling is confirmed as syntax. @internal */
export const sameSpellingSyntax = (span: SecretSpan): readonly [start: number, end: number] | undefined => syntaxBySpan.get(span);

/** The storage word a blob pattern starts with (`ENC <base64>`, `7 <hex>`); it is not part of the secret. */
const BLOB_STORAGE_WORD = /^(?:ENC|7)\s+/;

/**
 * The value at `start`..`end` is one blob: alone (`$9$...`, `%^%#...`), or
 * with the storage word before it (`ENC <base64>`, `7 <hex>`), which starts
 * at `before`.
 */
const isBlobValue = (line: string, start: number, end: number, before: number): boolean => {
  const text = line.slice(start, end);
  if (WHOLE_BLOBS.some((re) => re.test(text))) return true;
  return before >= 0 && before < start && WHOLE_BLOBS.some((re) => re.test(line.slice(before, end)));
};

const isQuoteCode = (c: number): boolean => c === 34 || c === 39;

/** `start`..`end` holds a character other than braces, `;`, whitespace and quotes: a brace-only word is structure, not a secret. */
const hasSecretText = (line: string, start: number, end: number): boolean => {
  for (let i = start; i < end; i++) {
    const c = line.charCodeAt(i);
    if (c !== 123 && c !== 125 && c !== 59 && !isAsciiSpace(c) && !isQuoteCode(c)) return true;
  }
  return false;
};

/**
 * The parts of `start`..`end` that are a secret: without a leading quote and
 * trailing quotes, `;` or `{` (as a word is read for its pieces), and
 * without PEM armour, which is not the secret. None when only braces, `;`,
 * whitespace and quotes are left (`}` in a one-line brace document).
 */
const innerParts = (line: string, start: number, end: number): Array<[number, number]> => {
  let s = start;
  let e = end;
  while (e > s && (isQuoteCode(line.charCodeAt(e - 1)) || line.charCodeAt(e - 1) === 59 || line.charCodeAt(e - 1) === 123)) e--;
  if (s < e && isQuoteCode(line.charCodeAt(s))) s++;
  if (!hasSecretText(line, s, e)) return [];
  const text = line.slice(s, e);
  if (!text.includes('-----')) return [[s, e]];
  const parts: Array<[number, number]> = [];
  let from = 0;
  const keep = (a: number, b: number): void => {
    while (a < b && (isAsciiSpace(text.charCodeAt(a)) || isQuoteCode(text.charCodeAt(a)))) a++;
    while (b > a && (isAsciiSpace(text.charCodeAt(b - 1)) || isQuoteCode(text.charCodeAt(b - 1)))) b--;
    if (hasSecretText(text, a, b)) parts.push([s + a, s + b]);
  };
  for (const m of text.matchAll(PEM_ARMOR)) {
    keep(from, m.index);
    from = m.index + m[0].length;
  }
  keep(from, text.length);
  return parts;
};

/**
 * Index of the token that starts the Junos marker `## SECRET-DATA` (any case)
 * when it ends the line after a word ending in `;` (`"$9$..."; ## SECRET-DATA`),
 * past the token `from`. `tokens.length` when the line has no such marker: any
 * other `##` text stays part of the value.
 */
const secretDataMarkerAt = (line: string, tokens: readonly Token[], from: number): number => {
  const k = tokens.length - 2;
  const before = tokens[k - 1];
  if (k <= from || !before || line.charCodeAt(before.end - 1) !== 59) return tokens.length;
  const hashes = tokens[k];
  const marker = tokens[k + 1];
  if (!hashes || !marker || line.slice(hashes.start, hashes.end) !== '##' || line.slice(marker.start, marker.end).toLowerCase() !== 'secret-data') {
    return tokens.length;
  }
  return k;
};

/** A storage word that is not an algorithm (`7`, `enc`, `cipher`): what stands right before a lone value. */
const isStorageBefore = (word: string): boolean => STORAGE_WORDS.has(word) && !AUTH_ALGORITHMS.has(word) && !PRIV_ALGORITHMS.has(word);

/**
 * Adds the pieces of a lone value (`SecretSpan.lone`) that `addPieces` leaves out for their length: each
 * piece shorter than `MIN_PIECE`, and each number however few digits it has (`7 Zq`, `ENC 123`).
 */
export const addLonePieces = (text: string, into: Set<string>): void => {
  const every = new Set<string>();
  addPieces(text, every, true, true);
  for (const piece of every) if (piece.length < MIN_PIECE || isNumber(piece)) into.add(piece);
};

/** The keyword values of a line in one reading of its quotes. */
interface ReadingSecrets {
  spans: SecretSpan[];
  /** Where the text projection masks to the end of the line (`maskStart`), -1 when nowhere. */
  from: number;
  /** A value was found (also a default community name, which has no span). */
  any: boolean;
}

interface NetSnmpArgument {
  start: number;
  body: number;
  end: number;
}

/** Net-SNMP config arguments, with quoting at the start of an argument and escapes in either form. */
const trapArguments = (line: string, afterDirective: number): NetSnmpArgument[] => {
  const args: NetSnmpArgument[] = [];
  let pos = afterDirective;
  while (pos < line.length) {
    while (isAsciiSpace(line.charCodeAt(pos))) pos++;
    if (pos >= line.length || line.charCodeAt(pos) === 35) break;
    const start = pos;
    const quote = isQuoteCode(line.charCodeAt(pos)) ? line.charCodeAt(pos++) : 0;
    const body = pos;
    while (pos < line.length) {
      const c = line.charCodeAt(pos);
      if (c === 92 && pos + 1 < line.length) pos += 2;
      else if (quote ? c === quote : isAsciiSpace(c)) break;
      else pos++;
    }
    args.push({ start, body, end: pos });
    if (quote && pos < line.length) pos++;
  }
  return args;
};

/** Exact Net-SNMP slots, with the supplied text offsets and independent of the tolerant quote readings. */
const netSnmpSecrets = (line: string, context: SecretLineContext, firstOnly: boolean): ReadingSecrets | undefined => {
  const directive = NET_SNMP_DIRECTIVE.exec(line);
  if (!directive) return;
  const spans: SecretSpan[] = [];
  let any = false;
  let from = -1;
  const add = (start: number, end: number, offset: number, next: number, community: boolean): void => {
    const shown = community && context.whole !== true && isDefaultCommunity(line.slice(start, end).replace(/\\(.)/g, '$1'));
    if (!any) from = shown ? next : offset;
    any = true;
    if (!firstOnly && !shown && end > start) spans.push({
      start, end, kind: isBlobValue(line, start, end, -1) ? 'blob' : community ? 'community' : 'value',
      earlier: true, word: true,
    });
  };
  if (directive[1]?.toLowerCase() !== 'trapsess') {
    const tokens = tokenize(line);
    const i = com2secCommunity(line, tokens);
    const slot = i >= 0 ? i : sinkCommunity(line, tokens);
    const value = tokens[slot];
    if (value) {
      for (const [start, end] of innerParts(line, value.start, value.end)) {
        add(start, end, value.start, tokens[slot + 1]?.start ?? -1, true);
      }
    }
    return { spans, from, any };
  }

  const args = trapArguments(line, directive[0].length);
  let leadingMetadata = true;
  for (let i = 0; i < args.length; i++) {
    const option = args[i];
    if (!option) break;
    const name = line.slice(option.body, option.end);
    if (leadingMetadata && option.start === option.body && TRAP_METADATA.test(name)) {
      i++;
      continue;
    }
    leadingMetadata = false;
    if (name === '--') break;
    const prefix = trapCredentialPrefix(line, option.body, option.end);
    if (prefix === 0) {
      if (TRAP_OPTION_WITH_ARGUMENT.test(name)) i++;
      continue;
    }
    let at = option.body + prefix;
    if (prefix === 3 && line.charCodeAt(at) === 61) at++;
    while (at < option.end && isAsciiSpace(line.charCodeAt(at))) at++;
    const community = line[option.body + 1] === 'c';
    if (at < option.end) {
      add(at, option.end, at, args[i + 1]?.start ?? -1, community);
    } else {
      const value = args[++i];
      if (value) add(value.body, value.end, value.start, args[i + 1]?.start ?? -1, community);
    }
  }
  return { spans, from, any };
};

/**
 * Where masking to the end of the line starts: the first value, or right after it when it is a default
 * community name (`snmp-server community public ****`); -1 when only punctuation (`{`, `;`) or nothing
 * follows a default name. It fails closed: the quote that opens the value, PEM armour in it and the
 * options after a default name are masked with the value, though no span holds them.
 */
const maskStart = (tokens: readonly Token[], values: readonly ValueStart[]): number => {
  const first = values[0];
  if (!first) return -1;
  if (!first.shown) return first.at;
  const rest = tokens.slice(first.token + 1);
  return rest.some((t) => t.word !== '') ? (rest[0]?.start ?? -1) : -1;
};

/**
 * The keyword values of a line in one reading of its quotes (`findValues`), as spans word by word: the
 * first word of each value, and the later words unless they read as options (every word when the
 * quoting is ambiguous). No word is let through for looking like a keyword or placeholder. A Junos
 * `## SECRET-DATA` marker after the value is no part of it (it would make the quoting look ambiguous);
 * the first span's `tail` reaches over it, as the word projection hides its words.
 */
const readingSecrets = (line: string, { text, everyQuote }: Reading, context: SecretLineContext, firstOnly: boolean): ReadingSecrets => {
  const { tokens, values } = findValues(text, context, firstOnly, everyQuote, undefined, text === line);
  const first = values[0];
  if (!first) return { spans: [], from: -1, any: false };
  // every value span starts at `from` or after it
  if (firstOnly) return { spans: [], from: maskStart(tokens, values), any: true };
  const starts = byToken(values);
  const comment = secretDataMarkerAt(line, tokens, first.token);
  const head = text.slice(first.at, tokens[comment]?.start ?? line.length);
  const ambiguous = isAmbiguousValue(head.includes('-----') ? head.replace(PEM_ARMOR, ' ') : head);
  const spans: SecretSpan[] = [];
  let owner = first;
  for (let i = first.token; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) break;
    const value = starts.get(i);
    if (value) {
      // A one-word option does not end an earlier value's loose tail.
      if (!value.single || owner.single) owner = value;
      // a default community name is the one word shown; a policy word before a value has no span
      if (value.shown || value.policy) continue;
    } else if (i >= comment) {
      continue;
    } else if (!ambiguous) {
      // `name=value` settings: the words after the value are other settings
      if (first.setting && text.slice(token.start, token.end).includes('=')) continue;
      const bare = text.slice(token.start, token.end).replace(/^["']|["';{]+$/g, '');
      if (owner.single || OPTION_WORD.test(bare)) continue;
    }
    const previous = tokens[i - 1];
    const before = previous?.start ?? -1;
    const lone = value?.at === token.start && isStorageBefore(previous?.word ?? '');
    for (const [start, end] of innerParts(line, value ? value.at : token.start, token.end)) {
      const kind: SecretSpanKind = isBlobValue(line, start, end, before) ? 'blob' : (value ?? owner).community ? 'community' : 'value';
      const span: SecretSpan = { start, end, kind };
      if (value?.earlier) span.earlier = true;
      if (value?.word) span.word = true;
      if (value?.sameSpellingSyntax) syntaxBySpan.set(span, Object.freeze([value.sameSpellingSyntax.start, value.sameSpellingSyntax.end] as const));
      if (!value) span.later = true;
      if (lone) span.lone = true;
      spans.push(span);
    }
  }
  const marker = tokens[tokens.length - 1];
  if (marker && comment < tokens.length) {
    // no word of the value holds a secret (`secret ; ## SECRET-DATA`): the marker's word is masked as the value's
    const lead = spans[0] ?? { start: marker.start, end: marker.end, kind: 'value', later: true };
    if (lead === spans[0]) lead.tail = marker.end;
    else spans.push(lead);
  }
  return { spans, from: maskStart(tokens, values), any: true };
};

/**
 * For `line`, the texts the pieces of a stretch `start`..`end` of it are read from: PEM armour is no
 * piece, so it is cut out of the stretch as a whole, of each word of it on its own (a word that holds
 * part of the armour keeps the rest of it), and of the line around the stretch (armour that only part of
 * the stretch holds). The line is read once; each stretch costs its own length.
 */
export const pieceTexts = (line: string): ((start: number, end: number) => string[]) => {
  if (!line.includes('-----')) return (start, end) => [line.slice(start, end)];
  const blanked = line.replace(PEM_ARMOR, (m) => ' '.repeat(m.length));
  const tokens = tokenize(line);
  return (start, end) => {
    const out = [line.slice(start, end).replace(PEM_ARMOR, ' '), blanked.slice(start, end)];
    // the tokens are in line order: find the first that ends after `start`
    let lo = 0;
    let hi = tokens.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((tokens[mid]?.end ?? 0) <= start) lo = mid + 1;
      else hi = mid;
    }
    for (let k = lo; k < tokens.length; k++) {
      const token = tokens[k];
      if (!token || token.start >= end) break;
      out.push(line.slice(Math.max(start, token.start), Math.min(end, token.end)).replace(PEM_ARMOR, ' '));
    }
    return out;
  };
};

/** Whether the character at `i` separates the pieces of a value (`PIECE_SPLIT`). */
export const isSeparatorAt = (text: string, i: number): boolean => {
  const code = text.charCodeAt(i);
  return code < 128 ? CHAR_CLASS[code] === 1 : /\s/.test(text[i] ?? '');
};

const isNameCharAt = (text: string, i: number): boolean => {
  const code = text.charCodeAt(i);
  return code < 128 && CHAR_CLASS[code] === 2;
};

/** A word that starts or ends with punctuation (`s3cret.`). */
const PUNCTUATION = /^[.:!?/]|[.:!?/]$/;

/** An attached credential may be echoed as part of its option, including in a rule's parameter list. */
const attachedTrapPiece = (text: string, lower: string, start: number, end: number, pieces: ReadonlySet<string>): [number, number] | undefined => {
  const prefix = trapCredentialPrefix(text, start, end);
  const value = start + prefix;
  if (prefix === 0 || value >= end) return undefined;
  if (pieces.has(lower.slice(value, end))) return [value, end];
  let stop = end;
  while (stop > value && PUNCTUATION.test(lower[stop - 1] ?? '')) stop--;
  return stop < end && pieces.has(lower.slice(value, stop)) ? [value, stop] : undefined;
};

/** Where `maskPieces` masks `text`: ranges in order, not overlapping. */
export const pieceSpans = (text: string, pieces: ReadonlySet<string>): Array<[number, number]> => {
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
    const attached = attachedTrapPiece(text, lower, s, e, pieces);
    if (attached) {
      spans.push(attached);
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
          const option = p !== s || end !== e ? attachedTrapPiece(text, lower, p, end, pieces) : undefined;
          if (option) {
            spans.push(option);
            p = end + 1;
            continue;
          }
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

/**
 * A line that is all part of another secret's value and has no secret keyword of its own
 * (`SecretLineContext.whole`): each piece of it long enough to be a secret (not `ro`, not a keyword, not
 * PEM armour), also of its words read without their quotes, where a message is masked by it
 * (`pieceSpans`). The separators between them stay (`<****> ****"; ## ****`).
 */
const wholeSpans = (line: string, marker: DeactivationMarker | undefined): SecretSpan[] => {
  // Blank only the directive at its source offset. The same spelling in the value is still a piece.
  const source = marker ? ' '.repeat(marker[1]) + line.slice(marker[1]) : line;
  const pieces = new Set<string>();
  addPieces(source.replace(PEM_ARMOR, ' '), pieces, false);
  return pieceSpans(source, pieces).map(([start, end]) => ({ start, end, kind: isBlobValue(line, start, end, -1) ? 'blob' : 'value', whole: true }));
};

/** Whether `line` holds a secret value, in either reading of a quote inside a word; `words`: the line split by `tokenize`, when it is. */
export const hasValue = (line: string, context: SecretLineContext, words?: Token[]): boolean =>
  findValues(line, context, true, false, words).values.length > 0 ||
  netSnmpSecrets(line, context, true)?.any === true ||
  (hasQuoteInWord(line) && findValues(line, context, true, true).values.length > 0);

/**
 * The blobs of `line`, each without its storage word: every match of each pattern on the line as written,
 * and on the line with the matches of the patterns before it blanked, as the patterns read it when they
 * were applied one after the other. A blob that runs on over the storage word of the next
 * (`%^%#...ENC <base64>ENC <base64>`) hides the second blob from the one reading and the first from the
 * other.
 */
export const blobSpans = (line: string): SecretSpan[] => {
  if (!BLOB_HINT.test(line)) return [];
  const spans: SecretSpan[] = [];
  let view = line;
  for (const re of BLOBS) {
    const from = spans.length;
    const seen = view === line ? undefined : new Set<string>();
    for (const text of seen ? [line, view] : [line]) {
      for (const m of text.matchAll(re)) {
        const word = BLOB_STORAGE_WORD.exec(m[0]);
        const start = m.index + (word ? word[0].length : 0);
        const end = m.index + m[0].length;
        const key = `${start}:${end}`;
        if (seen?.has(key)) continue;
        seen?.add(key);
        spans.push({ start, end, kind: 'blob' });
      }
    }
    if (spans.length > from) view = view.replace(re, (m) => '*'.repeat(m.length));
  }
  return spans;
};

/**
 * What the patterns find in a line wherever it stands, each whole and overlaps kept: URL passwords, XML
 * secret elements and blobs (a blob's run over a closing tag included). `secretSpans` joins one that
 * overlaps a keyword value into the value's span; the word projection masks each whole all the same.
 */
export const patternSpans = (line: string): SecretSpan[] => [...urlSpans(line), ...xmlSpans(line), ...lineBlobs(line)];

/**
 * The blobs of a line, and where a URL password holds whitespace or a quote, also those read with each
 * URL password as one word (`urlView`): a blob that runs into such a URL runs on over its password and
 * host, as it did when URL passwords were masked first.
 */
const lineBlobs = (line: string): SecretSpan[] => {
  const raw = blobSpans(line);
  const view = line.includes('://') ? urlView(line) : line;
  if (view === line) return raw;
  return [...raw, ...blobSpans(view).filter((b) => !raw.some((r) => r.start === b.start && r.end === b.end))];
};

/** Spans of URL passwords (`ftp://user:<pw>@host`). */
export const urlSpans = (line: string): SecretSpan[] => {
  if (!line.includes('://')) return [];
  const spans: SecretSpan[] = [];
  for (const m of line.matchAll(URL_PASSWORD)) {
    const start = m.index + (m[1] ?? '').length;
    const end = m.index + m[0].length - 1; // before the `@`
    if (end > start) spans.push({ start, end, kind: 'url-password' });
  }
  return spans;
};

/** Spans of the text of XML secret elements (`<phash>...</phash>`), inside a CDATA section, without surrounding whitespace. */
const xmlSpans = (line: string): SecretSpan[] => {
  if (!line.includes('</')) return [];
  const spans: SecretSpan[] = [];
  for (const m of line.matchAll(XML_SECRET)) {
    const name = m[1] ?? '';
    const inner = m[3] ?? '';
    if (!isXmlSecret(name, inner)) continue;
    let start = m.index + 1 + name.length + (m[2] ?? '').length + 1;
    let end = start + inner.length;
    if (inner.startsWith(CDATA_OPEN) && inner.endsWith(CDATA_CLOSE)) {
      start += CDATA_OPEN.length;
      end -= CDATA_CLOSE.length;
    }
    while (start < end && isAsciiSpace(line.charCodeAt(start))) start++;
    while (end > start && isAsciiSpace(line.charCodeAt(end - 1))) end--;
    if (end > start) spans.push({ start, end, kind: 'xml' });
  }
  return spans;
};

/**
 * `spans` sorted by start, without a span that overlaps one of `kept`
 * (sorted, not overlapping) or one before it in `spans`: the span found
 * first wins.
 */
const withoutOverlaps = (spans: readonly SecretSpan[], kept: readonly SecretSpan[]): SecretSpan[] => {
  const out: SecretSpan[] = [];
  let k = 0;
  let lastEnd = -1;
  for (const span of [...spans].sort((a, b) => a.start - b.start)) {
    while (k < kept.length && (kept[k]?.end ?? 0) <= span.start) k++;
    const next = kept[k];
    if ((next && next.start < span.end) || span.start < lastEnd) continue;
    out.push(span);
    lastEnd = span.end;
  }
  return out;
};

/**
 * Value spans joined with the URL and XML spans they overlap: one span over
 * all of them, with the kind of a span that covers it all (the whole value
 * word holding a URL), else of the URL or XML span. Both lists are sorted
 * and do not overlap.
 */
const joinSpans = (found: readonly SecretSpan[], values: readonly SecretSpan[]): SecretSpan[] => {
  const out: SecretSpan[] = [];
  let group: SecretSpan[] = [];
  let end = -1;
  const close = (): void => {
    const head = group[0];
    if (!head) return;
    const start = head.start;
    const kind = (group.find((s) => s.start === start && s.end === end) ?? group.find((s) => s.kind === 'url-password' || s.kind === 'xml') ?? head).kind;
    const span: SecretSpan = { start, end, kind };
    if (group.some((s) => s.earlier)) span.earlier = true;
    if (group.some((s) => s.word)) span.word = true;
    const source = group.find((s) => s.start === start && s.end === end && syntaxBySpan.has(s));
    const syntax = source && syntaxBySpan.get(source);
    if (syntax) syntaxBySpan.set(span, syntax);
    if (group.every((s) => s.later)) span.later = true;
    if (group.some((s) => s.whole)) span.whole = true;
    if (group.some((s) => s.lone)) span.lone = true;
    const tail = Math.max(...group.map((s) => s.tail ?? 0));
    if (tail > end) span.tail = tail;
    out.push(span);
  };
  for (const span of [...values, ...found].sort((a, b) => a.start - b.start)) {
    if (group.length > 0 && span.start < end) {
      group.push(span);
      end = Math.max(end, span.end);
      continue;
    }
    close();
    group = [span];
    end = span.end;
  }
  close();
  return out;
};

/** One reading of a line: the text its words are read from (the line, or a view of it) and how its quotes pair. */
interface Reading {
  text: string;
  everyQuote: boolean;
  /**
   * Only where the reading masks to the end of the line from counts, not its spans; `text` may differ from
   * the line in length, and this maps an offset in it to one in the line.
   */
  fromOnly?: (at: number) => number;
  /** A view of the line read for what the line's own readings miss (`readingsOf`). */
  view?: true;
}

/** The lexer's reading of the line as written: the one the config sanitiser keeps to. */
const lexerReading = (line: string): Reading[] => [{ text: line, everyQuote: false }];

/** A line-leading comment beginning with a credential statement that its comment style supports. */
const commentedStatement = (line: string): [start: number, end: number] | undefined => {
  let leader = line[0] === '\uFEFF' ? 1 : 0;
  while (line[leader] === ' ' || line[leader] === '\t') leader++;
  if (line[leader] !== '#' && (line[leader] !== '/' || line[leader + 1] !== '*')) return;
  const head = COMMENTED_HEAD.exec(line.slice(leader));
  const word = head?.[2]?.toLowerCase();
  if (!head || !word) return;
  const start = leader + head[0].length - word.length;
  const junosKey = word === 'ike-key' || word === 'community-name';
  const end = line.search(/[\r\n]/);
  const physical = end < 0 ? line : line.slice(0, end);
  if (head[1] === '/*') {
    if (!junosKey) return;
    const close = physical.indexOf('*/', start + word.length);
    if (close >= 0) return [start, close];
    return;
  }
  if (!junosKey && word !== 'createuser' && !isNetSnmpPassphrase(word) && !isNetSnmpCommunity(word) && !NET_SNMP_DIRECTIVE.test(physical.slice(start))) return;
  // A later bare hash starts a note. It remains part of an argument inside quotes or after an escape.
  const last = trapArguments(physical, start).at(-1);
  if (!last) return;
  const closedQuote = last.body > last.start && physical[last.end] === physical[last.start];
  return [start, last.end + (closedQuote ? 1 : 0)];
};

/**
 * The secrets of a line in the given readings: the spans of what any reading finds, and the earliest
 * place a reading masks to the end of the line from. `firstOnly`: what masking to the end of the line
 * needs, the spans before `from` (no keyword value's span is looked for: each starts at `from` or after
 * it). `whole`: where a reading finds no keyword of the line's own, each word is a secret; with
 * `context.whole`, also where one does (`<v> { password <v2>; }` below a bare secret keyword).
 */
const secretsIn = (line: string, context: SecretLineContext, readings: readonly Reading[], firstOnly: boolean, whole: boolean): LineSecrets => {
  const found = readings.map((reading) => readingSecrets(line, reading, context, firstOnly || reading.fromOnly !== undefined));
  const netSnmp = netSnmpSecrets(line, context, firstOnly);
  const comment = commentedStatement(line);
  let inComment: LineSecrets | undefined;
  if (comment) {
    const [start, end] = comment;
    const text = line.slice(start, end);
    // The bounded body starts with the directive, so this adds only one reading level.
    const raw = readings.filter((r) => r.text === line && !r.view && !r.fromOnly).map(({ everyQuote }) => ({ text, everyQuote }));
    inComment = secretsIn(text, context, raw, firstOnly, false);
    for (const span of inComment.spans) {
      span.start += start;
      span.end += start;
      if (span.tail !== undefined) span.tail += start;
    }
    if (inComment.from >= 0) inComment.from += start;
  }
  // the views of the line (`Reading.view`) find what the line's own readings do, or less
  // a line all of which is part of another value (`context.whole`) masks the words beside its own values too
  const beside = context.whole === true;
  const all = whole && found.some((r, i) => (beside || !r.any) && readings[i]?.view !== true && readings[i]?.fromOnly === undefined);
  const rest = all ? wholeSpans(line, deactivationMarkerAt(line, context)) : [];
  const classicAuth = context.continues || context.markup ? undefined : classicSrosByContext?.get(context);
  // The stored slot supplements the ordinary spans, so no legacy mask is lost.
  const auth = classicAuth?.source === line ? { start: classicAuth.start, end: classicAuth.end, kind: 'value', word: true } as const : undefined;
  if (auth) rest.push(auth);
  // `joinSpans` joins the spans of readings that overlap
  const values =
    found.length === 1 && rest.length === 0 && !netSnmp?.spans.length && !inComment?.spans.length
      ? (found[0]?.spans ?? [])
      : [...found.flatMap((r, i) => (readings[i]?.fromOnly ? [] : r.spans)), ...(netSnmp?.spans ?? []), ...(inComment?.spans ?? []), ...rest].sort((a, b) => a.start - b.start);
  let from = netSnmp?.from ?? inComment?.from ?? -1;
  for (const [i, r] of found.entries()) {
    const at = r.from < 0 ? -1 : (readings[i]?.fromOnly?.(r.from) ?? r.from);
    if (at >= 0 && (from < 0 || at < from)) from = at;
  }
  const spans = values.length === 0 && !hasPatternHint(line) ? [] : spansWith(line, values);
  const algorithm = classicAuth?.algorithm;
  // The extra word may be excluded from an inherited-piece check only when it is still a separate span.
  if (algorithm && auth && !values.some((s) => s !== auth && s.start < auth.end && auth.start < (s.tail ?? s.end))) {
    const own = spans.find((s) => s.start === auth.start && s.end === auth.end && s.tail === undefined && s.kind === auth.kind);
    if (own) (classicSrosAlgorithm ??= new WeakMap()).set(own, algorithm);
  }
  return all ? { spans, from, whole: true } : { spans, from };
};

const isBlankable = (c: number): boolean => isAsciiSpace(c) || isQuoteCode(c);

/**
 * `line` with each URL password replaced by the mask (`ftp://u:****@h`), as the text projection read it
 * before its spans, and a map from an offset in that text to one in the line (an offset inside a mask
 * maps to where the password starts); undefined when the line has no URL password.
 */
const maskedUrlView = (line: string): { text: string; at: (v: number) => number } | undefined => {
  const urls = urlSpans(line);
  if (urls.length === 0) return undefined;
  let text = '';
  let last = 0;
  const marks: Array<{ view: number; start: number; end: number }> = [];
  for (const span of urls) {
    if (span.start < last) continue;
    text += line.slice(last, span.start);
    marks.push({ view: text.length, start: span.start, end: span.end });
    text += '****';
    last = span.end;
  }
  text += line.slice(last);
  const at = (v: number): number => {
    let shift = 0;
    for (const m of marks) {
      if (v < m.view) break;
      if (v < m.view + 4) return m.start;
      shift = m.end - (m.view + 4);
    }
    return v + shift;
  };
  return { text, at };
};

/**
 * `line` with the whitespace and quotes inside each URL password replaced by a word character, so the URL
 * is one word (`http://a:b c@d` reads as `http://a:bxc@d`); `line` itself when none holds any.
 */
const urlView = (line: string): string => {
  let out = '';
  let at = 0;
  for (const span of urlSpans(line)) {
    for (let i = Math.max(at, span.start); i < span.end; i++) {
      if (!isBlankable(line.charCodeAt(i))) continue;
      out += `${line.slice(at, i)}x`;
      at = i + 1;
    }
  }
  return at === 0 ? line : out + line.slice(at);
};

/** A quoted word that runs to the end of the line without its closing quote. */
const isUnclosed = (line: string, token: Token): boolean => {
  if (!token.quoted) return false;
  let end = token.end;
  while (end > token.start + 1 && (line.charCodeAt(end - 1) === 59 || line.charCodeAt(end - 1) === 123)) end--;
  return end - token.start < 2 || line.charCodeAt(end - 1) !== line.charCodeAt(token.start);
};

/**
 * Every reading of a line that `lineSecrets` takes the union of: the lexer's; where a quote stands inside
 * a word (`l'admin`), the one where every quote opens a string; on a line with a URL password, both again
 * with each password masked, for where masking to the end of the line starts (the URL is then one word
 * however its password reads, as the text projection read it before its spans); and where some reading leaves a quote never closed
 * (`username a"b="c " password 0 <v>`), the line with every quote (and PEM armour) read as blanks of the
 * same length.
 */
const readingsOf = (line: string, context: SecretLineContext): Reading[] => {
  const quoteInWord = hasQuoteInWord(line);
  const readings: Reading[] = [{ text: line, everyQuote: false }];
  if (quoteInWord) readings.push({ text: line, everyQuote: true });
  const url = line.includes('://') ? maskedUrlView(line) : undefined;
  if (url) {
    readings.push({ text: url.text, everyQuote: false, fromOnly: url.at });
    if (hasQuoteInWord(url.text)) readings.push({ text: url.text, everyQuote: true, fromOnly: url.at });
  }
  // a reading finds a value only on a line with a secret word (`findValues`)
  if ((quoteInWord || line.includes('"') || line.includes("'")) && (context.snmp === true || SECRET_HINT.test(line))) {
    const unclosed = tokenize(line).some((t) => isUnclosed(line, t)) || (quoteInWord && tokenizeOpeningEveryQuote(line).some((t) => isUnclosed(line, t)));
    if (unclosed) {
      // PEM armour, which a quoted value held as one word, is no word of a value
      const blank = line.replace(/["']/g, ' ');
      readings.push({ text: blank.includes('-----') ? blank.replace(PEM_ARMOR, (m) => ' '.repeat(m.length)) : blank, everyQuote: false, view: true });
    }
  }
  return readings;
};

/** The secrets of a line: what every projection masks. */
export interface LineSecrets {
  /** `secretSpans`. */
  spans: SecretSpan[];
  /** A local parser interval and the original spans used for whole-word masking elsewhere on the line. */
  xmlOpener?: { start: number; end: number; inherited: readonly SecretSpan[] };
  /**
   * Where the text projection masks to the end of the line: the first keyword value, failing closed
   * (`maskStart`); -1 when the line holds none.
   */
  from: number;
  /**
   * The line was read as all part of another secret's value: its words are pieces of a message whole,
   * also as they read with their quotes removed, whether or not a span stands on the line (`x="y Zq"9`
   * prints as `x=y Zq9`, and no piece of it stands on the line long enough to be a span).
   */
  whole?: true;
}

/**
 * The one reading of the secrets of a line that every masking output projects: `secretSpans` and where
 * a value starts. A line with a quote inside a word (`l'admin`) is read both ways, and what either
 * reading finds is a secret. `context` as for `maskSecretText`. `firstOnly`: only what masking from
 * `from` to the end of the line needs (the spans before `from`, and `from`). `whole`: a reading that
 * finds no value of the line's own reads each word as a secret, as `context.whole` does (which also
 * masks a default community name, and the words beside a value of the line's own); a node's source line
 * is read so, in its own context.
 */
export const lineSecrets = (line: string, context: SecretLineContext = {}, firstOnly = false, whole = context.whole === true): LineSecrets => {
  const inherited = !whole && context.snmp !== true && !mayHoldSecret(line)
    ? { spans: [], from: -1 }
    : secretsIn(line, context, readingsOf(line, context), firstOnly, whole);
  const opener = xmlPasswordOpeners?.get(context);
  if (opener?.source !== line) return inherited;
  const { start, end } = opener;
  return {
    ...inherited,
    spans: joinSpans([{ start, end, kind: 'xml' }], inherited.spans),
    xmlOpener: { start, end, inherited: inherited.spans },
  };
};

/** `line` may hold a URL password, an XML element or a blob (what `spansWith` finds without a value). */
const hasPatternHint = (line: string): boolean => line.includes('://') || line.includes('</') || BLOB_HINT.test(line);

/**
 * Whether `line` holds a secret word or a pattern's hint. No reading finds a value without a secret word
 * (or an SNMP context), and no pattern without its hint: without either, `lineSecrets` finds nothing
 * unless the line is all part of another secret's value.
 */
export const mayHoldSecret = (line: string): boolean => SECRET_HINT.test(line) || hasPatternHint(line);

/**
 * `secretSpans` with the keyword values `values`. A blob that overlaps a span joins it: the span starts
 * where the blob does when that is earlier (`$1$...-ftp://u:<pw>@h`, `$1$...</description><phash>`) and
 * ends where the blob does when that is later (`$9$...-----BEGIN`), except over the closing tag of an XML
 * element whose text it is, which is a `tail` (`<phash>$1$...</phash>`).
 */
const spansWith = (line: string, values: readonly SecretSpan[]): SecretSpan[] => {
  const found = withoutOverlaps([...urlSpans(line), ...xmlSpans(line)], []);
  const spans = joinSpans(found, values);
  const all = lineBlobs(line).sort((a, b) => a.start - b.start);
  if (all.length === 0) return spans;
  const blobs = withoutOverlaps(all, spans);
  const out = blobs.length === 0 ? spans : [...spans, ...blobs].sort((a, b) => a.start - b.start);
  if (blobs.length === all.length) return out;
  // both lists sorted by start, and the spans do not overlap: one sweep
  let k = 0;
  let grew = false;
  for (const blob of all) {
    while (k < out.length && (out[k]?.end ?? 0) <= blob.start) k++;
    const span = out[k];
    if (!span || span.start >= blob.end || span === blob) continue;
    if (blob.start < span.start) span.start = blob.start;
    if (blob.end <= span.end) continue;
    // the closing tag of the element whose text the blob is runs over is a trailer; any other text it
    // runs over is the blob's own
    if (span.kind === 'xml' && line.startsWith('</', span.end)) {
      if (blob.end > (span.tail ?? span.end)) span.tail = blob.end;
    } else {
      span.end = blob.end;
      if (span.tail !== undefined && span.tail <= span.end) delete span.tail;
      grew = true;
    }
  }
  return grew ? joinOverlaps(out) : out;
};

/** `spans` (sorted by start) with the spans that overlap joined into one, as `joinSpans` joins them. */
const joinOverlaps = (spans: readonly SecretSpan[]): SecretSpan[] => {
  const out: SecretSpan[] = [];
  for (const span of spans) {
    const last = out[out.length - 1];
    if (!last || span.start >= last.end) {
      out.push(span);
      continue;
    }
    if (span.end > last.end) last.end = span.end;
    const tail = Math.max(last.tail ?? 0, span.tail ?? 0);
    if (tail > last.end) last.tail = tail;
    else delete last.tail;
    if (span.earlier) last.earlier = true;
    if (span.word) last.word = true;
    if (span.start !== last.start || span.end !== last.end) syntaxBySpan.delete(last);
    else {
      const syntax = syntaxBySpan.get(span);
      if (syntax) syntaxBySpan.set(last, syntax);
    }
    if (span.whole) last.whole = true;
    if (span.lone) last.lone = true;
    if (!span.later) delete last.later;
  }
  return out;
};

/** A function that finds the secret spans of a line in a context. */
type SpanReader = (line: string, context: SecretLineContext) => SecretSpan[];

/** No blank in `start`..`end` of `text`. */
const isBare = (text: string, start: number, end: number): boolean => {
  for (let i = start; i < end; i++) if (isAsciiSpace(text.charCodeAt(i))) return false;
  return true;
};

/**
 * The line with its markup blanked out, offsets kept: tag delimiters (`<`, `</`, `>`, `/>`) and the text of
 * each element become spaces, and so does a closing tag, or a tag that is only a name (`<phash>`), whole.
 * What is left is what the keyword tables read as words: the names and attributes of opening tags, and
 * text after a closing tag; a tag alone never reads as a keyword with the next tag as its value.
 */
const markupView = (text: string): string => {
  let out = '';
  let inTag = false;
  /** The tag being read is a closing one. */
  let closing = false;
  /** The tag being read goes whole. */
  let whole = false;
  let elementText = false;
  let quote = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i] ?? '';
    let keep = true;
    if (inTag) {
      if (quote !== '') {
        if (c === quote) quote = '';
      } else if (c === '"' || c === "'") {
        quote = c;
      } else if (c === '>' || (c === '/' && text[i + 1] === '>')) {
        keep = false;
        if (c === '>') {
          inTag = false;
          elementText = !closing && text[i - 1] !== '/';
        }
      }
      if (whole) keep = false;
    } else if (c === '<') {
      inTag = true;
      closing = text[i + 1] === '/';
      const end = text.indexOf('>', i);
      whole = closing || (end > i && isBare(text, i + 1, end));
      elementText = false;
      keep = false;
    } else {
      keep = !elementText;
    }
    out += keep ? c : ' ';
  }
  return out;
};

/** The value at `start` is that of a `name="…"` attribute (any case). */
const isNameAttribute = (line: string, start: number): boolean => /(?:^|[\s=])name=["']?$/i.test(line.slice(Math.max(0, start - 7), start));

/**
 * The spans `read` finds on an XML line (`SecretLineContext.markup`): secret elements from the line as it
 * is (also where a keyword value read from it runs over one), and keyword values from the line without its markup (`markupView`), so a value never takes in the
 * `"`, `>` or `/>` that closes a tag. A value that is a whole attribute (`<snmp-community name="c"/>`) is
 * cut to what its quotes hold, and a community read from a `name="…"` attribute is the name of an element.
 */
const markupSpans = (line: string, context: SecretLineContext, read: SpanReader): SecretSpan[] => {
  const own = read(line, context).filter((s) => s.kind === 'xml');
  // an element that a keyword value read from the line as it is runs over is still an element (in an SNMP
  // section, `<snmp-community name="c"/><snmp-community-string>v</snmp-community-string>`)
  const added: SecretSpan[] = [];
  for (const e of xmlSpans(line)) if (!own.some((s) => s.start < e.end && e.start < s.end)) added.push(e);
  let out = [...own, ...added];
  for (const span of read(markupView(line), context)) {
    const meets = (e: SecretSpan): boolean => e.start < span.end && span.start < e.end;
    if (span.kind === 'xml' || own.some(meets)) continue;
    // a value that runs on over an added element from before it (`password 'v <key>w</key>`) takes it in, as
    // when the element was not read: the value is one secret
    const over = added.filter(meets);
    if (over.length > 0) {
      if (over.some((e) => e.start <= span.start)) continue;
      out = out.filter((e) => !over.includes(e));
      out.push({ start: span.start, end: Math.max(span.end, ...over.map((e) => e.end)), kind: span.kind });
      continue;
    }
    let { start, end } = span;
    let at = start;
    while (at < end && line[at] !== '=' && !isQuoteCode(line.charCodeAt(at)) && !isAsciiSpace(line.charCodeAt(at))) at++;
    if (at > start && line[at] === '=' && isQuoteCode(line.charCodeAt(at + 1))) {
      const close = line.indexOf(line[at + 1] ?? '"', at + 2);
      start = at + 2;
      if (close >= start && close < end) end = close;
    }
    if (end > start && !(span.kind === 'community' && isNameAttribute(line, start))) out.push({ start, end, kind: span.kind });
  }
  return out.sort((a, b) => a.start - b.start);
};

/**
 * `read` with the parts of the context it does not read itself: on an XML line (`markup`) as `markupSpans`
 * reads it; on a line that takes up a statement begun before it (`continues`), after that statement, with
 * the spans on the line alone, from where it starts. The readers pass over both fields.
 */
const inContext =
  (read: SpanReader) =>
  (line: string, context: SecretLineContext = {}): SecretSpan[] => {
    const head = context.continues ?? '';
    const text = head + line;
    const spans = context.markup ? markupSpans(text, context, read) : read(text, context);
    if (head === '') return spans;
    const out: SecretSpan[] = [];
    for (const span of spans) {
      if (span.end <= head.length) continue;
      span.start = Math.max(span.start, head.length) - head.length;
      span.end -= head.length;
      if (span.tail !== undefined) span.tail -= head.length;
      out.push(span);
    }
    return out;
  };

/**
 * Every secret of a line, in line order, not overlapping: the words of each
 * keyword value (word by word, with the options between and after them
 * kept), URL passwords, XML secret elements and blobs anywhere; on a line
 * with a quote inside a word, what either reading of it finds. A trailing
 * Junos `## SECRET-DATA` marker after a `;` is not part of a value. On a
 * line that is all part of another secret's value (`whole`) with no keyword
 * of its own, each word is a secret. `context` as for `maskSecretText`, with
 * `continues` and `markup` as the config sanitiser reads a line.
 */
export const secretSpans = inContext((line, context) => lineSecrets(line, context).spans);

/**
 * One reading of the quotes of a line: how it splits into words, and the
 * secret spans found that way. The config sanitiser reads a line that holds
 * a quote inside a word (`l'admin`) both ways and keeps what either finds.
 * @internal
 */
export interface QuoteReading {
  words: Tokenizer;
  spans: (line: string, context?: SecretLineContext) => SecretSpan[];
}

/**
 * Both readings at once: `tokenize`, and `secretSpans` without the view of the line that reads its quotes
 * as blanks (`readingsOf`). That view's spans can stand right before a keyword's own value, and the config
 * sanitiser reads a small number after another value as a key number, which it keeps.
 * @internal
 */
export const BOTH_READINGS: QuoteReading = {
  words: tokenize,
  spans: inContext((line, context) => {
    // only a line with a quote has that view
    const readings = line.includes('"') || line.includes("'") ? readingsOf(line, context) : [];
    return readings.some((r) => r.view) ? secretsIn(line, context, readings.filter((r) => !r.view), false, context.whole === true).spans : lineSecrets(line, context).spans;
  }),
};

/** A quote inside a word is a character of the word, as the line lexer reads it: `secretSpans` in that reading only. @internal */
export const LEXER_READING: QuoteReading = {
  words: tokenize,
  spans: inContext((line, context) => secretsIn(line, context, lexerReading(line), false, context.whole === true).spans),
};

/** Every quote outside a quoted string opens one, also a quote inside a word: `secretSpans` in that reading only. @internal */
export const EVERY_QUOTE_READING: QuoteReading = {
  words: tokenizeOpeningEveryQuote,
  spans: inContext((line, context) => secretsIn(line, context, [{ text: line, everyQuote: true }], false, context.whole === true).spans),
};
