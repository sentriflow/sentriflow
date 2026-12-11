import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import type { LineTable } from './lines';
import { isValidIPv4 } from '../ip/extractor';

const ssl = /^ssl profile [a-z0-9][\w.-]*$/i;

function stunBody(mode: ConfigNode): boolean {
  const items = mode.children;
  if (/^server$/i.test(mode.id)) {
    return items.length >= 2 && items.every((item, i) => !item.children.length &&
      (i === items.length - 1 ? ssl.test(item.id) : /^local-interface Ethernet[1-9]\d*(?:\/\d+){0,2}$/i.test(item.id)));
  }
  return /^client$/i.test(mode.id) && items.length > 0 && items.every(profile => {
    const [ip, tls] = profile.children;
    if (!/^server-profile [a-z0-9][\w.-]*$/i.test(profile.id) || profile.children.length !== 2 ||
        !ip || !tls || ip.children.length || tls.children.length || !ssl.test(tls.id)) return false;
    const address = /^ip address ([\d.]+)$/i.exec(ip.id)?.[1];
    return !!address && isValidIPv4(address);
  });
}

// STUN has its own global mode. Require both separators and every physical
// line of the indented block. Neither separator establishes a following peer.
export function eosRouterGlobals(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  const lines = doc.lines();
  const roots = doc.topLevel();
  for (const [i, stun] of roots.entries()) {
    if (!/^stun$/i.test(stun.id) || stun.indent || stun.children.length !== 1) continue;
    const router = roots[i - 1];
    const mode = stun.children[0];
    if (!router || router.type !== 'section' || router.blockDepth !== 0 || router.indent || router.children.length ||
        !/^router traffic-engineering$/i.test(router.id) || !mode || !mode.indent || !stunBody(mode)) continue;
    let at = router.loc.startLine;
    const present = (node: ConfigNode): boolean => {
      const line = at++;
      const raw = lines[line - table.first];
      return raw !== undefined && node.loc.startLine === line && table.statementAt(line) === node && !node.block && !node.placedBy &&
        !node.lexicalScope && (raw === node.rawText || raw + '\r' === node.rawText);
    };
    const complete = (node: ConfigNode): boolean => node.type === 'command' && present(node) &&
      node.children.every(child => child.indent === node.indent + mode.indent && complete(child));
    const separator = (line: number): boolean => lines[line - table.first] === '!' && table.kind(line) === 'comment';
    if (!present(router) || !separator(at)) continue;
    at++;
    if (complete(stun) && separator(at)) confirmed.add(stun);
  }
}
