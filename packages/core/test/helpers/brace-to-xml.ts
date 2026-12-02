// packages/core/test/helpers/brace-to-xml.ts

import type { ConfigNode } from '../../src/types/ConfigNode';

/** A block or keyword usable as an XML element name. */
const ELEMENT_NAME = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

/** `keyword [ a b ]`, the brace display of a member list. */
const MEMBER_LIST = /^(\S+)\s+\[\s*(.*?)\s*\]$/;

function escapeXml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** An element for a block or bare statement: `<name>` or `<entry name="...">`. */
function openTag(label: string, selfClosing: boolean): { open: string; close: string } {
  const end = selfClosing ? '/>' : '>';
  if (ELEMENT_NAME.test(label)) {
    return { open: `<${label}${end}`, close: selfClosing ? '' : `</${label}>` };
  }
  return { open: `<entry name="${escapeXml(label)}"${end}`, close: selfClosing ? '' : '</entry>' };
}

/**
 * Converts a PAN-OS brace-format AST into the XML the brace display is shown
 * for: a block becomes an element (`<entry name="...">` when its name is not
 * an XML name), `key value;` a text element, `key [ a b ];` a `<member>` list
 * and a bare statement an empty element.
 *
 * Statements the PAN-OS brace display never shows (more than one unquoted
 * value, `key [ ]` lists mixed with other values) have no XML form: the
 * result is null. This direction is deterministic, which makes it a reliable
 * oracle for testing the XML-to-hierarchy conversion.
 */
export function braceAstToXml(ast: ConfigNode[]): string | null {
  const out: string[] = ['<?xml version="1.0"?>', '<config version="11.1.0" urldb="paloaltonetworks">'];
  let representable = true;

  const visit = (nodes: ConfigNode[], depth: number): void => {
    const pad = '  '.repeat(depth);
    for (const node of nodes) {
      if (node.type === 'virtual_root') {
        visit(node.children, depth);
        continue;
      }
      if (node.type === 'comment') continue;

      if (node.children.length > 0) {
        const label = node.params.length === 1 ? (node.params[0] ?? node.id) : node.id;
        if (node.params.length !== 1) representable = false;
        const tag = openTag(label, false);
        out.push(`${pad}${tag.open}`);
        visit(node.children, depth + 1);
        out.push(`${pad}${tag.close}`);
        continue;
      }

      const list = MEMBER_LIST.exec(node.id);
      if (list?.[1] && list[2] !== undefined) {
        const members = list[2].split(/\s+/).filter(Boolean);
        out.push(`${pad}<${list[1]}>`);
        for (const member of members) out.push(`${pad}  <member>${escapeXml(member)}</member>`);
        out.push(`${pad}</${list[1]}>`);
        continue;
      }

      const [keyword, value, ...rest] = node.params;
      if (keyword === undefined || rest.length > 0) {
        representable = false;
        continue;
      }
      if (value === undefined) {
        out.push(`${pad}${openTag(keyword, true).open}`);
      } else if (ELEMENT_NAME.test(keyword)) {
        out.push(`${pad}<${keyword}>${escapeXml(value)}</${keyword}>`);
      } else {
        representable = false;
      }
    }
  };

  visit(ast, 1);
  out.push('</config>');
  return representable ? out.join('\n') + '\n' : null;
}
