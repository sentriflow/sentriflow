const cipherNames = /^(?:aes(?:128|192|256)-(?:cbc|ctr|gcm(?:@openssh\.com)?)|chacha20-poly1305(?:@openssh\.com)?|3des-(?:cbc|ctr)|blowfish-cbc|cast128-cbc|arcfour(?:128|256)?|rijndael-cbc@lysator\.liu\.se|des-cbc)$/;
const macNames = /^(?:hmac-(?:md5(?:-96)?|sha1(?:-96)?|sha2-(?:256|512)|sha(?:256|512)|ripemd160)(?:-etm@openssh\.com|@openssh\.com)?|umac-(?:64|128)(?:-etm)?@openssh\.com)$/;

export const sshCipherName = (value: string): boolean => cipherNames.test(value);
export const sshMacName = (value: string): boolean => macNames.test(value);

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
