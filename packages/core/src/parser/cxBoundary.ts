// A complete local account setting has no body. Still require a global
// command on each following line, including after a redacted ciphertext.
const globals = [
  /^clock timezone (?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)\/[a-z]+(?:[_-][a-z]+)*$/i,
  /^module [1-9]\/(?:[1-9]|1[0-2]) product-number [a-z0-9]{6}$/i,
  /^(?:no ip icmp redirect|profile leaf)$/i,
];
const cxCommands = { test: (id: string) => globals.some(pattern => pattern.test(id)) };

export function cxRequired(id: string): Pick<RegExp, 'test'> | undefined {
  if (/^user [a-z0-9_.-]+ group (?:administrators|operators) password ciphertext (?:[a-z0-9+/]+={0,2}|\*+|<[a-z]+>)$/i.test(id)) {
    return cxCommands;
  }
  return undefined;
}
