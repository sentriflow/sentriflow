// Names the config sanitiser keeps, and the shape of a domain name (gecko#60, design D9).
// Values are matched by string scanning only; nothing here builds a RegExp from input.

/**
 * Public services shared by millions of devices, so they identify no one (D9). A name is kept when it
 * equals an entry or ends in `.` plus an entry; an entry that starts with `.` (a reserved top-level
 * name) matches as a suffix only. The list is closed: it grows only by a change to D9 with a reason.
 * `localhost.localdomain` is PAN-OS's own device entry, which vendor detection reads.
 */
export const KEPT_NAMES: readonly string[] = [
  'pool.ntp.org',
  'time.google.com',
  'time.cloudflare.com',
  'time.nist.gov',
  'time.windows.com',
  'time.apple.com',
  'example.com',
  'example.net',
  'example.org',
  'localhost',
  'localhost.localdomain',
  '.example',
  '.invalid',
  '.test',
];

/** A name without one trailing root dot, in lower case. */
const normalName = (name: string): string => (name.endsWith('.') ? name.slice(0, -1) : name).toLowerCase();

/** True when `name` is on the D9 allowlist (case-insensitive, on label boundaries). */
export const isKeptName = (name: string): boolean => {
  const n = normalName(name);
  if (n === '') return false;
  for (const kept of KEPT_NAMES) {
    if (kept.startsWith('.')) {
      if (n.length > kept.length && n.endsWith(kept)) return true;
    } else if (n === kept || (n.length > kept.length && n.endsWith(kept) && n[n.length - kept.length - 1] === '.')) {
      return true;
    }
  }
  return false;
};

/** Last labels that are file extensions, not top-level names (D9). */
const FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  'cfg',
  'conf',
  'txt',
  'bin',
  'crt',
  'key',
  'pem',
  'log',
  'tar',
  'gz',
  'img',
  'swi',
  'rsc',
  'xml',
  'json',
  'yml',
  'yaml',
]);

const MAX_NAME = 253;
const MAX_LABEL = 63;
const MIN_TLD = 2;
const MAX_TLD = 24;

const isLowerLetter = (c: string): boolean => c >= 'a' && c <= 'z';
const isDigit = (c: string): boolean => c >= '0' && c <= '9';
const isHexDigit = (c: string): boolean => isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

/** A label of lower-case letters, digits and hyphens that starts with a letter or digit. */
const isLabel = (label: string): boolean => {
  if (label === '' || label.length > MAX_LABEL) return false;
  const first = label[0] ?? '';
  if (!isLowerLetter(first) && !isDigit(first)) return false;
  for (const c of label) if (!isLowerLetter(c) && !isDigit(c) && c !== '-') return false;
  return true;
};

/** `aaaa.bbbb.cccc`: a Cisco dotted MAC address, not a name (preflight B4). */
const isDottedMac = (labels: readonly string[]): boolean =>
  labels.length === 3 && labels.every((l) => l.length === 4 && [...l].every(isHexDigit));

/**
 * D9 shape test for a token found outside any identity statement: two or more dot-separated labels
 * of lower-case letters, digits and hyphens (preflight C5: upper case marks an object name), whose
 * last label is 2 to 24 letters and not a file extension. Three groups of four hex digits are a MAC
 * address (preflight B4). One trailing root dot is allowed.
 */
export const looksLikeDomainName = (token: string): boolean => {
  const name = token.endsWith('.') ? token.slice(0, -1) : token;
  if (name === '' || name.length > MAX_NAME) return false;
  const labels = name.split('.');
  if (labels.length < 2 || !labels.every(isLabel)) return false;
  const tld = labels[labels.length - 1] ?? '';
  if (tld.length < MIN_TLD || tld.length > MAX_TLD || ![...tld].every(isLowerLetter)) return false;
  if (FILE_EXTENSIONS.has(tld)) return false;
  return !isDottedMac(labels);
};
