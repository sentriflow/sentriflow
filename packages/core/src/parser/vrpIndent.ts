import type { ConfigDocument } from '../engine/document';
import type { ConfigNode } from '../types/ConfigNode';
import { isValidIPv4 } from '../ip/extractor';
import type { LineTable } from './lines';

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
  let expected: RegExp | undefined;
  let next = 0;
  let margin = '';
  const group: ConfigNode[] = [];
  for (const node of doc.topLevel()) {
    const line = node.loc.startLine;
    const raw = lines[line - table.first];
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
