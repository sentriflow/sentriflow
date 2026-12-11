// Junos wildcards select a single object name, including any '/' in that
// name. File globs split paths and give '**' a separate meaning. Use one
// state per input position and charge the full grid before allocating it.
export function junosWildcard(pattern: string, name: string): boolean {
  const states = new Uint8Array(name.length + 1);
  states[0] = 1;
  const lastClose = pattern.lastIndexOf(']');
  for (let i = 0; i < pattern.length; i++) {
    const token = pattern[i];
    if (token === '*') {
      for (let j = 1; j <= name.length; j++) if (states[j - 1]) states[j] = 1;
      continue;
    }
    const negate = pattern[i + 1] === '!';
    const start = i + (negate ? 2 : 1);
    const search = start + (pattern[start] === ']' ? 1 : 0);
    const end = token === '[' && search <= lastClose ? pattern.indexOf(']', search) : -1;
    for (let j = name.length; j > 0; j--) {
      const ch = name.charAt(j - 1);
      let match = token === '?' || token === ch;
      if (end >= 0) {
        match = negate;
        for (let k = start; k < end; k++) {
          const lo = pattern.charAt(k);
          if (pattern[k + 1] === '-' && k + 2 < end) k += 2;
          if (lo <= ch && ch <= pattern.charAt(k)) {
            match = !negate;
            break;
          }
        }
      }
      states[j] = match && states[j - 1] ? 1 : 0;
    }
    states[0] = 0;
    if (end >= 0) i = end;
  }
  return states[name.length] === 1;
}
