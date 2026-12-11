import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import { isValidIPv4 } from '../ip/extractor';
import { hasIndentedFollower, matchesSource, type LineTable } from './lines';

const clock = /^clock timezone [a-z0-9_.-]+ (?:plus|minus) (?:0\d|1[0-2]):[0-5]\d:[0-5]\d$/i;
const banner = /^banner enable$/i;
const services = /^(?:firewall statistic system enable|pki ocsp response cache (?:refresh interval|number) 0|undo dns proxy|license-server domain (?=.{1,253}$)[a-z0-9]{1,63}(?:\.[a-z0-9]{1,63})*|web-manager enable)$/i;

function peers(id: string): RegExp | undefined {
  if (/^snmp-agent$/i.test(id)) return clock;
  const route = /^ip route-static 0\.0\.0\.0 0\.0\.0\.0 ([\d.]+)$/i.exec(id);
  if (route?.[1] && isValidIPv4(route[1])) return banner;
  if (/^vlan batch(?: [1-9]\d{0,3})+$/i.test(id) &&
      id.split(' ').slice(2).every(vlan => Number(vlan) <= 4094)) return services;
  return undefined;
}

/** Some VRP exports indent even standalone commands. Only accept complete
 * groups separated by column-zero # lines, with the same physical margin
 * as the one-line section that began the run. Never change masking scope. */
export function vrpIndentedGlobals(doc: ConfigDocument, table: LineTable, confirmed: Set<ConfigNode>): void {
  const lines = doc.lines();
  const separator = (line: number) => lines[line - table.first] === '#' && table.kind(line) === 'comment';
  const roots = doc.topLevel();
  const isolated = (node: ConfigNode, line: number) =>
    !node.indent && !node.placedBy && matchesSource(node, line, lines, table) && separator(line + 1);
  let expected: RegExp | undefined;
  let next = 0;
  let margin = '';
  const group: ConfigNode[] = [];
  for (const [index, node] of roots.entries()) {
    const line = node.loc.startLine;
    const raw = lines[line - table.first];
    const previous = roots[index - 1];
    if (previous && node.type === 'command' && isolated(node, line) &&
        previous.loc.startLine === line - 2 && separator(line - 1)) {
      // An immediate # closes the load command before any indented lines
      // grouped beneath it. Those lines gain no evidence of their own.
      if (confirmed.has(previous) && clock.test(previous.id) &&
          /^portal local-server load flash:\/[a-z0-9][a-z0-9_-]{0,63}\.zip$/i.test(node.id)) {
        confirmed.add(node);
      }
      if (!node.children.length && previous.type === 'section' && previous.blockDepth === 0 &&
          !previous.children.length && isolated(previous, line - 2)) {
        const range = /^user-interface vty ([0-9]|1[0-9]|20) ([0-9]|1[0-9]|20)$/i.exec(previous.id);
        if (range && Number(range[1]) <= Number(range[2]) && /^wlan ac$/i.test(node.id) && !hasIndentedFollower(lines, table, line)) confirmed.add(node);
        const warranty = roots[index + 1];
        if (/^stack$/i.test(previous.id) && /^license$/i.test(node.id) && warranty?.type === 'command' &&
            !warranty.children.length && /^warranty$/i.test(warranty.id) && isolated(warranty, line + 2) &&
            !hasIndentedFollower(lines, table, line + 2)) {
          confirmed.add(node);
          confirmed.add(warranty);
        }
      }
    }
    if (!node.indent || node.children.length || node.block || node.placedBy || node.lexicalScope !== undefined ||
        raw === undefined || table.statementAt(line) !== node || (raw !== node.rawText && raw + '\r' !== node.rawText)) {
      expected = undefined;
      group.length = 0;
      continue;
    }
    const prefix = /^[ \t]+/.exec(raw)?.[0];
    if (node.type === 'section') {
      group.length = 0;
      expected = prefix && node.blockDepth === 0 && separator(line + 1) ? peers(node.id) : undefined;
      margin = prefix ?? '';
      next = line + 2;
      continue;
    }
    if (!expected || node.type !== 'command' || line !== next || prefix !== margin || !expected.test(node.id)) {
      expected = undefined;
      group.length = 0;
      continue;
    }
    group.push(node);
    next = line + 1;
    if (separator(next)) {
      for (const item of group) confirmed.add(item);
      group.length = 0;
      next++;
    }
  }
}
