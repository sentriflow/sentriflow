import { isValidIPv4 } from '../ip/extractor';

/** Complete standard numbered ACL entries with an explicit source selector. */
export function iosBoundary(id: string): boolean {
  const entry = /^access-list (?:[1-9]\d?|1[3-9]\d\d) (?:permit|deny) (?:any|([\d.]+) ([\d.]+))$/i.exec(id);
  if (!entry) return false;
  return !entry[1] || (isValidIPv4(entry[1]) && !!entry[2] && isValidIPv4(entry[2]));
}
