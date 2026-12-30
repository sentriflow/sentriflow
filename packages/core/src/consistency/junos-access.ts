import type { ConfigDocument } from '../engine/document';
import { hasControlChar } from '../parser/controlChars';
import { emptyJunosValue, junosMemberSpans } from '../parser/junosMembers';
import { scanParameters } from '../parser/lexLine';
import type { ConfigNode } from '../types/ConfigNode';
import { quotedNotice, sshCipherName, sshMacName } from './access-values';
import { identifier, numberIn } from './endpoints';
import type { FleetEvidence } from './evidence';

const sshDimensions = ['sshVersion', 'sshCiphers', 'sshMacs'] as const;
const loginDimensions = ['loginBanner', 'execBanner', 'aaaAuthorization', 'sessionTimeout'] as const;
const systemDimensions = [...sshDimensions, ...loginDimensions, 'aaaAuthentication'] as const;
export const junosAccessDimensions = [...systemDimensions, 'snmpSecurity'] as const;
type Dimension = typeof junosAccessDimensions[number];
type LocatedValues = { values: string[]; sources: ConfigNode[] };

const groupDirective = (name: string) => /^(apply-groups|apply-groups-except)$/.test(name);
export const junosPermissionNames: readonly string[] = Object.freeze([
  'access', 'access-control', 'admin', 'admin-control', 'all', 'clear', 'configure', 'control', 'edit',
  'field', 'firewall', 'firewall-control', 'floppy', 'flow-tap', 'flow-tap-control', 'idp-profiler',
  'interface', 'interface-control', 'maintenance', 'network', 'reset', 'rollback', 'routing',
  'routing-control', 'secret', 'secret-control', 'security', 'security-control', 'shell', 'snmp',
  'snmp-control', 'system', 'system-control', 'trace', 'trace-control', 'view', 'view-configuration',
]);
const specialPermissions = /^(?:(?:allow|deny)-(?:commands|configuration)(?:-regexps)?|permissions-regexps)$/;
const authenticationMethods = new Map([['password', 'local'], ['radius', 'radius'], ['tacplus', 'tacacs+']]);
const bannerTypes = new Map<string, 'loginBanner' | 'execBanner'>([['message', 'loginBanner'], ['announcement', 'execBanner']]);
const sshSettings = new Map<string, typeof sshDimensions[number]>([['protocol-version', 'sshVersion'], ['ciphers', 'sshCiphers'], ['macs', 'sshMacs']]);
const vacmModels = /^(?:usm|v1|v2c|any)$/;
const vacmModes = new Map([['none', 'no-auth-no-priv'], ['authentication', 'auth-no-priv'], ['privacy', 'auth-priv']]);
const usmAuthentication = /^authentication-(?:none|md5|sha|sha1|sha(?:-?224|-?256|-?384|-?512))$/;
const usmPrivacy = /^privacy-(?:none|des|3des|aes(?:128|192|256))$/;

const keyword = (node: ConfigNode) => node.words[0]?.text ?? '';
const children = (node: ConfigNode) => node.children.filter((child) => child.type !== 'comment');
const startOf = (document: ConfigDocument, node: ConfigNode) => node.loc.startLine - document.startLine;

function affectedSettings(path: string[]): readonly Dimension[] {
  const [root, setting, part, child] = path;
  if (groupDirective(root ?? '')) return junosAccessDimensions;
  if (root === 'snmp') return ['snmpSecurity'];
  if (root !== 'system') return [];
  if (path.length === 1 || groupDirective(setting ?? '')) return systemDimensions;
  if (setting === 'authentication-order') return ['aaaAuthentication'];
  if (setting === 'tacplus-options') return ['aaaAuthorization'];
  if (setting === 'services') {
    if (path.length === 2 || groupDirective(part ?? '')) return sshDimensions;
    if (part === 'ssh') {
      const dimension = sshSettings.get(child ?? '');
      if (dimension) return [dimension];
      if (!child || groupDirective(child)) return sshDimensions;
    }
  }
  if (setting === 'login') {
    if (path.length === 2 || groupDirective(part ?? '')) return loginDimensions;
    const banner = bannerTypes.get(part ?? '');
    if (banner) return [banner];
    if (part === 'class') {
      const option = path[4] ?? '';
      if (option === 'idle-timeout') return ['sessionTimeout'];
      if (option === 'permissions' || specialPermissions.test(option)) return ['aaaAuthorization'];
      if (!option || groupDirective(option)) return ['aaaAuthorization', 'sessionTimeout'];
    }
  }
  return [];
}

export function extractJunosAccess(document: ConfigDocument, evidence: FleetEvidence, setFormat: boolean): boolean {
  const seen = new Map<string, ConfigNode>();
  let trustworthyScope = true;
  const issue = (dimension: Dimension, ...nodes: ConfigNode[]) =>
    evidence.issue(dimension, 'Malformed, conflicting, or unsupported Junos management setting.', ...nodes);

  function unique(key: string, dimension: Dimension, node: ConfigNode): boolean {
    const previous = seen.get(key);
    if (previous) {
      issue(dimension, previous, node);
      return false;
    }
    seen.set(key, node);
    return true;
  }

  function inherit(node: ConfigNode, dimensions: readonly Dimension[]): boolean {
    if (!groupDirective(keyword(node))) return false;
    if (!emptyJunosValue(node)) {
      for (const dimension of dimensions) {
        evidence.issue(dimension, 'Junos group inheritance may affect the configured settings.', node);
      }
    }
    return true;
  }

  function literal(node: ConfigNode, delimiter: string): boolean {
    const first = node.words[0];
    const last = node.words.at(-1);
    return !!first && !first.quoted && !!last &&
      !hasControlChar(setFormat ? node.rawText : node.rawText.slice(first.start, last.end)) &&
      (setFormat || node.rawText.slice(last.end).trimStart().startsWith(delimiter));
  }

  function sourceAt(node: ConfigNode, line: number): ConfigNode {
    return line === node.loc.startLine ? node : { ...node, loc: { ...node.loc, startLine: line } };
  }

  function braceList(
    node: ConfigNode,
    open: number,
    valid: (value: string) => boolean,
  ): LocatedValues | undefined {
    const values: string[] = [];
    const sources = [node];
    const lines = document.lines();
    const first = startOf(document, node);
    let comment = false;
    let closed = false;
    // Junos represents brace-form list continuation as sibling nodes. Read
    // only the list grammar, stopping at the first unexpected token.
    for (let index = first; index < lines.length; index++) {
      const raw = index === first ? lines[index]!.slice(open + 1) : lines[index]!;
      if (hasControlChar(raw)) return undefined;
      const count = values.length;
      for (const [token] of raw.matchAll(/\/\*|\*\/|[#[\];]|[^\s#[\];/*]+|[*/]/g)) {
        if (comment) {
          if (token === '*/') comment = false;
        } else if (token === '#') {
          break;
        } else if (token === '/*') {
          comment = true;
        } else if (closed) {
          if (token !== ';' || !values.length) return undefined;
          if (index !== first && values.length > count) sources.push(sourceAt(node, document.startLine + index));
          return { values, sources };
        } else if (token === ']') {
          closed = true;
        } else {
          if (!valid(token) || values.includes(token)) return undefined;
          values.push(token);
        }
      }
      if (index !== first && values.length > count) sources.push(sourceAt(node, document.startLine + index));
    }
    return undefined;
  }

  function valuesOf(node: ConfigNode, valid: (value: string) => boolean): LocatedValues | undefined {
    const first = node.words[0];
    if (!setFormat && first && !first.quoted && !node.children.length) {
      const offset = first.end + (node.rawText.slice(first.end).match(/^\s*/)?.[0].length ?? 0);
      if (node.rawText[offset] === '[' && !hasControlChar(node.rawText.slice(first.start, offset))) {
        return braceList(node, offset, valid);
      }
    }
    const words = node.words.slice(1);
    const sources = [node];
    if (!literal(node, ';')) return undefined;
    if (node.children.length) {
      if (!setFormat || words.length) return undefined;
      for (const child of children(node)) {
        if (child.children.length || !literal(child, ';')) return undefined;
        sources.push(child);
      }
    }
    const values: string[] = [];
    for (const tokens of [words, ...sources.slice(1).map((source) => source.words)]) {
      if (!tokens.length) continue;
      if (tokens.some((word) => word.quoted)) return undefined;
      const text = tokens.map((word) => word.text).join(' ');
      const list = /^\[\s*(.+?)\s*\]$/.exec(text);
      if (!list && tokens.length !== 1) return undefined;
      const members = list?.[1]?.split(/\s+/) ?? tokens.map((word) => word.text);
      if (!members.every(valid)) return undefined;
      values.push(...members);
    }
    if (!values.length || new Set(values).size !== values.length) return undefined;
    const spans = junosMemberSpans(node);
    if (spans) {
      if (!Array.isArray(spans)) return undefined;
      return { values, sources: spans.map(({ line }) => sourceAt(node, line)) };
    }
    return { values, sources };
  }

  function banner(node: ConfigNode, dimension: 'loginBanner' | 'execBanner'): void {
    if (setFormat && emptyJunosValue(node)) return;
    if (!unique(dimension, dimension, node)) return;
    if (node.children.length) {
      issue(dimension, ...node.children);
      return;
    }
    const line = startOf(document, node);
    const documentLines = document.lines();
    const first = node.words[0];
    const source = setFormat
      ? documentLines.slice(line, (node.lastLine ?? node.loc.startLine) - document.startLine + 1).join('\n')
      : node.rawText;
    const prefix = setFormat ? /^\s*set\s+system\s+login\s+(?:message|announcement)\s+/.exec(source) : undefined;
    const offset = setFormat ? prefix?.[0].length : first ? first.end + (source.slice(first.end).match(/^\s*/)?.[0].length ?? 0) : undefined;
    if (offset !== undefined && source[offset] === '"' && !/^"(?:[^"\\]|\\[^\r\n])*"/.test(source.slice(offset))) {
      // Another line may be part of this text even when the brace parser
      // interpreted it as a statement.
      evidence.unassessed('Unterminated Junos notice prevents reliable scope assessment.', node);
      trustworthyScope = false;
      return;
    }
    const quoted = offset === undefined ? undefined : quotedNotice(source, offset, 'junos');
    const tail = quoted ? source.slice(quoted.end).trimStart() : '';
    if (first?.quoted || node.children.length || !quoted || (setFormat ? !!tail.trim() : !tail.startsWith(';')) ||
        hasControlChar(source.slice(setFormat ? 0 : first?.start, quoted.end))) {
      issue(dimension, node);
      return;
    }
    evidence.notice(dimension, node, quoted.body);
  }

  function loginClass(node: ConfigNode): void {
    const dimensions = ['aaaAuthorization', 'sessionTimeout'] as const;
    const name = node.words[1]?.text ?? '';
    if (node.words.length !== 2 || node.words[1]?.quoted || !identifier.test(name) || !literal(node, '{')) {
      for (const dimension of dimensions) issue(dimension, node);
      return;
    }
    for (const option of children(node)) {
      if (inherit(option, dimensions)) continue;
      const field = keyword(option);
      if (field === 'idle-timeout') {
        const value = option.words[1];
        if (!unique(`timeout ${name}`, 'sessionTimeout', option)) continue;
        if (!literal(option, ';') || option.children.length || option.words.length !== 2 ||
            value?.quoted || !numberIn(value?.text, 0, 1440)) {
          issue('sessionTimeout', option);
        } else {
          evidence.add('sessionTimeout', option, `login-class ${name} ${Number(value!.text) * 60}s`);
        }
      } else if (field === 'permissions') {
        if (!unique(`permissions ${name}`, 'aaaAuthorization', option)) continue;
        const permissions = valuesOf(option, (value) => junosPermissionNames.includes(value));
        if (!permissions) issue('aaaAuthorization', option);
        else for (const source of permissions.sources) {
          evidence.add('aaaAuthorization', source, `login-class ${name} permissions ${permissions.values.sort().join(' ')}`);
        }
      } else if (specialPermissions.test(field)) {
        evidence.issue('aaaAuthorization', 'Junos login class contains command or configuration authorization expressions.', option);
      }
    }
  }

  function login(node: ConfigNode): void {
    if (node.words.length !== 1 || !literal(node, '{')) {
      for (const dimension of loginDimensions) issue(dimension, node);
      return;
    }
    for (const child of children(node)) {
      if (inherit(child, loginDimensions)) continue;
      const field = keyword(child);
      const bannerType = bannerTypes.get(field);
      if (bannerType) banner(child, bannerType);
      else if (field === 'class') loginClass(child);
    }
  }

  function ssh(services: ConfigNode): void {
    if (services.words.length !== 1 || !literal(services, '{')) {
      for (const dimension of sshDimensions) issue(dimension, services);
      return;
    }
    for (const node of children(services)) {
      if (inherit(node, sshDimensions) || keyword(node) !== 'ssh') continue;
      // The bare "ssh;" statement enables the service with its defaults.
      if (node.words.length !== 1 || !literal(node, '{') && !literal(node, ';')) {
        for (const dimension of sshDimensions) issue(dimension, node);
        continue;
      }
      for (const option of children(node)) {
        if (inherit(option, sshDimensions)) continue;
        const dimension = sshSettings.get(keyword(option));
        if (!dimension || !unique(dimension, dimension, option)) continue;
        if (emptyJunosValue(option)) continue;
        if (dimension === 'sshVersion') {
          const versions = valuesOf(option, (value) => /^(?:v1|v2|v1v2)$/.test(value));
          if (!versions || versions.values.length > 1 && versions.values.includes('v1v2')) {
            issue(dimension, option);
          } else {
            const numbers = versions.values.includes('v1v2') ? ['1', '2'] : versions.values.sort().map((version) => version.slice(1));
            for (const source of versions.sources) evidence.add(dimension, source, `server ${numbers.join(' ')}`);
          }
        } else {
          const algorithms = valuesOf(option, dimension === 'sshCiphers' ? sshCipherName : sshMacName);
          if (!algorithms) issue(dimension, option);
          else for (const source of algorithms.sources) evidence.add(dimension, source, `server ${algorithms.values.join(' ')}`);
        }
      }
    }
  }

  function tacacsAuthorization(node: ConfigNode): void {
    const dimension = 'aaaAuthorization';
    const option = node.words[1];
    if (option) {
      if (option.text === 'no-cmd-authorization') {
        if (node.words.length !== 2 || option.quoted || node.children.length || !literal(node, ';')) issue(dimension, node);
        else if (unique('tacacs+ command authorization', dimension, node)) evidence.add(dimension, node, 'commands tacacs+ disabled');
      } else if (groupDirective(option.text)) {
        evidence.issue(dimension, 'Junos group inheritance may affect the configured settings.', node);
      }
    } else if (!literal(node, '{')) {
      issue(dimension, node);
    } else {
      for (const child of children(node)) {
        if (inherit(child, [dimension]) || keyword(child) !== 'no-cmd-authorization') continue;
        if (!literal(child, ';') || child.words.length !== 1 || child.children.length) issue(dimension, child);
        else if (unique('tacacs+ command authorization', dimension, child)) evidence.add(dimension, child, 'commands tacacs+ disabled');
      }
    }
  }

  function authenticatedUser(node: ConfigNode): void {
    const dimension = 'snmpSecurity';
    if (!literal(node, '{') || node.words.length !== 2 || !node.words[1]?.text) {
      issue(dimension, node);
      return;
    }
    const options = children(node);
    const authentication = options.filter((child) => keyword(child).startsWith('authentication-'));
    const privacy = options.filter((child) => keyword(child).startsWith('privacy-'));
    for (const option of options) inherit(option, [dimension]);
    for (const [settings, valid, kind] of [[authentication, usmAuthentication, 'authentication'], [privacy, usmPrivacy, 'privacy']] as const) {
      if (settings.length > 1) {
        issue(dimension, ...settings);
        return;
      }
      const setting = settings[0];
      if (!setting) continue;
      const mode = keyword(setting);
      const credentials = children(setting);
      const credential = credentials[0];
      if (!valid.test(mode) || setting.words.length !== 1 ||
          (mode.endsWith('-none') ? !literal(setting, ';') || credentials.length > 0
            : !literal(setting, '{') || !credential || credentials.length !== 1 || !credential.words[1]?.text ||
              credential.words.length !== 2 || !literal(credential, ';') || credential.children.length ||
              ![kind + '-key', kind + '-password'].includes(keyword(credential)))) {
        issue(dimension, setting);
        return;
      }
    }
    const authenticates = !!authentication[0] && keyword(authentication[0]) !== 'authentication-none';
    const encrypts = !!privacy[0] && keyword(privacy[0]) !== 'privacy-none';
    if (encrypts && !authenticates) {
      issue(dimension, node);
      return;
    }
    const value = authenticates ? encrypts ? 'auth-priv' : 'auth-no-priv' : 'no-auth-no-priv';
    const mode = authentication.length || privacy.length ? `v3 ${value}` : 'v3';
    for (const source of [...authentication, ...privacy, node]) evidence.add(dimension, source, mode);
  }

  function snmpV3(node: ConfigNode): void {
    const dimension = 'snmpSecurity';
    if (!literal(node, '{') || node.words.length !== 1) {
      issue(dimension, node);
      return;
    }
    for (const section of children(node)) {
      if (inherit(section, [dimension])) continue;
      if (keyword(section) === 'usm') {
        if (!literal(section, '{') || section.words.length !== 1) {
          issue(dimension, section);
          continue;
        }
        for (const engine of children(section)) {
          if (inherit(engine, [dimension]) || !/^(?:local|remote)-engine$/.test(keyword(engine))) continue;
          if (!literal(engine, '{') || engine.words.length !== (keyword(engine) === 'local-engine' ? 1 : 2)) {
            issue(dimension, engine);
            continue;
          }
          for (const user of children(engine)) {
            if (!inherit(user, [dimension]) && keyword(user) === 'user') authenticatedUser(user);
          }
        }
      } else if (keyword(section) === 'vacm') {
        readVacm(section, []);
      }
    }
  }

  function readVacm(node: ConfigNode, path: string[]): void {
    const dimension = 'snmpSecurity';
    if (inherit(node, [dimension])) return;
    const nextPath = [...path, ...node.words.map((word) => word.quoted ? '' : word.text)];
    if (nextPath[1] && nextPath[1] !== 'access') return;
    if (nextPath.length > 2 && nextPath[2] !== 'group') {
      issue(dimension, node);
      return;
    }
    const modelAt = nextPath.indexOf('security-model', 5);
    const levelAt = nextPath.indexOf('security-level', modelAt + 2);
    if (modelAt < 0 || levelAt < 0 || !nextPath[levelAt + 1]) {
      const nested = children(node);
      if (!nested.length && modelAt >= 0 && !emptyJunosValue(node)) issue(dimension, node);
      for (const child of nested) readVacm(child, nextPath);
      return;
    }
    const model = nextPath[modelAt + 1] ?? '';
    if (!literal(node, '{') || !vacmModels.test(model)) {
      issue(dimension, node);
      return;
    }
    const mode = vacmModes.get(nextPath[levelAt + 1]!);
    if (model === 'any') {
      evidence.issue(dimension, 'Junos VACM permits an unspecified SNMP security model.', node);
    } else if (model === 'usm' && mode) {
      evidence.add(dimension, node, `v3 ${mode}`);
    } else if ((model === 'v1' || model === 'v2c') && mode === 'no-auth-no-priv') {
      evidence.add(dimension, node, model);
    } else {
      issue(dimension, node);
    }
  }

  function snmp(node: ConfigNode): void {
    const dimension = 'snmpSecurity';
    if (!literal(node, '{') || node.words.length !== 1) {
      issue(dimension, node);
      return;
    }
    for (const child of children(node)) {
      if (inherit(child, [dimension])) continue;
      const name = keyword(child);
      if (name === 'v3') snmpV3(child);
      else if (name === 'community') {
        if (!literal(child, '{') && !literal(child, ';') || child.words.length !== 2 || !child.words[1]?.text) {
          issue(dimension, child);
        } else {
          evidence.add(dimension, child, 'v1', 'v2c');
          for (const option of children(child)) inherit(option, [dimension]);
        }
      } else if (name === 'trap-group') {
        if (!literal(child, '{') || child.words.length !== 2 || !child.words[1]?.text) {
          issue(dimension, child);
          continue;
        }
        for (const option of children(child)) {
          if (inherit(option, [dimension]) || keyword(option) !== 'version') continue;
          const value = option.words[1]?.text;
          if (!literal(option, ';') || option.words[1]?.quoted || option.words.length !== 2 || option.children.length ||
              !/^(?:v1|v2|all)$/.test(value ?? '')) issue(dimension, option);
          else if (value === 'all') evidence.add(dimension, option, 'v1', 'v2c');
          else evidence.add(dimension, option, value === 'v1' ? 'v1' : 'v2c');
        }
      }
    }
  }

  if (setFormat) {
    // The trie can merge a value-less command with a later complete path and
    // suppress earlier explicit resets. The physical declaration remains relevant.
    const continued = new Set<number>();
    for (const node of document.statements()) {
      for (let line = node.loc.startLine + 1; node.lastLine !== undefined && line <= node.lastLine; line++) continued.add(line);
    }
    for (const [index, raw] of document.lines().entries()) {
      if (continued.has(index + document.startLine) || !/^\s*(?:set|delete|insert|rename|copy|replace)\s/.test(raw)) continue;
      const words = scanParameters(raw);
      const [verb, ...path] = words.map((word) => word.text);
      const affected = affectedSettings(path);
      if (!affected.length) continue;
      const incomplete = /^system (?:authentication-order|login (?:message|announcement|class)|services ssh (?:protocol-version|ciphers|macs))$/.test(path.join(' ')) ||
        path[0] === 'system' && path[1] === 'login' && path[2] === 'class' &&
          path.length === 5 && /^(?:idle-timeout|permissions)$/.test(path[4] ?? '');
      if (verb !== 'set' || incomplete) {
        for (const dimension of affected) {
          evidence.record(dimension, 'Junos management setting is incomplete or modified by a relative command.', [index + document.startLine + 1]);
        }
      }
    }
  }

  for (const node of document.topLevel()) {
    if (inherit(node, junosAccessDimensions)) continue;
    if (keyword(node) === 'snmp') snmp(node);
    else if (keyword(node) === 'system') {
      if (node.words.length !== 1 || !literal(node, '{')) {
        for (const dimension of affectedSettings(node.words.map((word) => word.text))) issue(dimension, node);
        continue;
      }
      for (const child of children(node)) {
        if (inherit(child, systemDimensions)) continue;
        switch (keyword(child)) {
          case 'login': login(child); break;
          case 'services': ssh(child); break;
          case 'tacplus-options': tacacsAuthorization(child); break;
          case 'authentication-order': {
            const dimension = 'aaaAuthentication';
            if (!unique(dimension, dimension, child) || emptyJunosValue(child)) break;
            const order = valuesOf(child, (value) => authenticationMethods.has(value));
            if (!order) issue(dimension, child);
            else for (const source of order.sources) {
              evidence.add(dimension, source, `login ${order.values.map((value) => authenticationMethods.get(value)).join(' ')}`);
            }
            break;
          }
        }
      }
    } else if (/^(?:login|services|authentication-order|tacplus-options|ssh|message|announcement)$/.test(keyword(node))) {
      evidence.unassessed('Junos management settings appear without a complete system hierarchy.', node);
      trustworthyScope = false;
    }
  }
  return trustworthyScope;
}
