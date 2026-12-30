/** Recognized names for both capture parsing and policy controls. These include legacy algorithms. */
export const sshCipherNames: readonly string[] = Object.freeze([
  ...[128, 192, 256].flatMap(bits => ['cbc', 'ctr', 'gcm', 'gcm@openssh.com'].map(mode => `aes${bits}-${mode}`)),
  'chacha20-poly1305', 'chacha20-poly1305@openssh.com', '3des-cbc', '3des-ctr', 'blowfish-cbc', 'cast128-cbc',
  'arcfour', 'arcfour128', 'arcfour256', 'rijndael-cbc@lysator.liu.se', 'des-cbc',
]);
export const sshMacNames: readonly string[] = Object.freeze([
  ...['md5', 'md5-96', 'sha1', 'sha1-96', 'sha2-256', 'sha2-512', 'sha256', 'sha512', 'ripemd160']
    .flatMap(name => ['', '-etm@openssh.com', '@openssh.com'].map(suffix => `hmac-${name}${suffix}`)),
  'umac-64@openssh.com', 'umac-64-etm@openssh.com', 'umac-128@openssh.com', 'umac-128-etm@openssh.com',
]);

const ciphers = new Set(sshCipherNames);
const macs = new Set(sshMacNames);
export const sshCipherName = (value: string): boolean => ciphers.has(value);
export const sshMacName = (value: string): boolean => macs.has(value);

/** The closing quote is needed to verify the rest of the CLI statement. */
export function quotedNotice(source: string, start: number, escapes: 'junos' | 'fortios'): { body: string; end: number } | undefined {
  const quote = source[start];
  if (quote !== '"' && (escapes !== 'fortios' || quote !== "'")) return undefined;
  let body = '';
  for (let index = start + 1; index < source.length; index++) {
    const character = source[index]!;
    if (character === quote) return { body, end: index + 1 };
    if (character !== '\\') {
      body += character;
      continue;
    }
    const next = source[++index];
    if (next === quote || next === '\\') body += next;
    else if (escapes === 'junos' && next === 'n') body += '\n';
    else if (escapes === 'junos' && next === 't') body += '\t';
    else return undefined;
  }
  return undefined;
}
