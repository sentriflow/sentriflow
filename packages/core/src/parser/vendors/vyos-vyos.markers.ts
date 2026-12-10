import {
  compatibilityWeight,
  matchesPattern,
  reportSampleLine,
  sampleMarker,
  type DetectionMarker,
  type DetectionPattern,
  type DetectionWitnessSink,
} from './detectionMarker';
import { VYOS_SET_MARKERS } from './detectionSetForm';

const vendorId = 'vyos';
const versionFooter = /^(\/\/|\/\*)\s*(===\s*)?(vyos|vyatta)-config-version:/m;
const firewallOpener = /^\s*firewall\s*\{/;
const firewallName = /name\s+\S+\s*\{/;
const numberedRule = /rule\s+\d+/;
const firewallStatement =
  /^\s*(rule\s+\d+|(address|network|port|interface|mac|domain|ipv6-address|ipv6-network)-group\s+\S+)\s*\{/;

const vyosSetConstituents = [
  'interfaces-ethernet-or-service-ssh', 'firewall-settings', 'service-options',
  'interface-family', 'system-options', 'routing-policy', 'virtual-interface',
];
const vyosSetPatterns: readonly DetectionPattern[] = VYOS_SET_MARKERS.map((pattern, index) => [
  vyosSetConstituents[index] ?? 'vyos/set-specific', pattern,
]);

/** Emit the accepted line and, when needed, the alternative identified by the predicate. */
function reportBraceLine(
  lines: readonly string[],
  index: number,
  [id, pattern]: DetectionPattern,
  witness: DetectionWitnessSink,
): void {
  if (typeof id === 'string') {
    reportSampleLine(lines, index, id, witness);
  } else {
    const match = pattern.exec(lines[index] ?? '');
    if (match) reportSampleLine(lines, index, id(match), witness);
  }
}

/**
 * The original bounded brace scans each start at the named outer block, count
 * braces on following lines, and test the body before closing the block.
 * The nested variants remember their intermediate opener until that close.
 */
function braceBlockMarker(
  id: string,
  rank: number,
  opener: DetectionPattern,
  body: DetectionPattern,
  intermediate?: DetectionPattern,
): DetectionMarker {
  return {
    id,
    vendorId,
    weight: compatibilityWeight(rank),
    matches({ lines }, witness) {
      let block = -1;
      let middle = -1;
      let braceDepth = 0;
      for (const [index, line] of lines.entries()) {
        if (opener[1].test(line)) {
          block = index;
          braceDepth = 1;
          continue;
        }
        if (block < 0) continue;
        braceDepth += (line.match(/\{/g) || []).length;
        braceDepth -= (line.match(/\}/g) || []).length;
        if (intermediate?.[1].test(line)) middle = index;
        if ((!intermediate || middle >= 0) && body[1].test(line)) {
          /* @capture */ if (witness) {
            reportBraceLine(lines, block, opener, witness);
            if (intermediate) reportBraceLine(lines, middle, intermediate, witness);
            reportBraceLine(lines, index, body, witness);
          }
          return true;
        }
        if (braceDepth <= 0) {
          block = -1;
          middle = -1;
        }
      }
      return false;
    },
  };
}

/* @ordinary-helper */
function hasVyOSFirewallRuleBlock(lines: readonly string[], witness?: DetectionWitnessSink): boolean {
  let block = -1;
  let named = -1;
  let braceDepth = 0;
  for (const [index, line] of lines.entries()) {
    if (firewallOpener.test(line)) {
      block = index;
      braceDepth = 1;
      continue;
    }
    if (block < 0) continue;
    braceDepth += (line.match(/\{/g) || []).length;
    braceDepth -= (line.match(/\}/g) || []).length;
    if (firewallName.test(line)) named = index;
    if (named >= 0 && numberedRule.test(line)) {
      /* @capture */ if (witness) {
        reportSampleLine(lines, block, 'firewall-block', witness);
        reportSampleLine(lines, named, 'name-block', witness);
        reportSampleLine(lines, index, 'numbered-rule', witness);
      }
      return true;
    }
    if (firewallStatement.test(line)) {
      /* @capture */ if (witness) {
        const group = firewallStatement.exec(line)?.[2];
        reportSampleLine(lines, block, 'firewall-block', witness);
        reportSampleLine(lines, index, group ? group + '-group-block' : 'numbered-rule', witness);
      }
      return true;
    }
    if (braceDepth <= 0) {
      block = -1;
      named = -1;
    }
  }
  return false;
}

const exportComment = /^\/\*\s*.+\s*\*\/$/m;
const exportBlock = /^\s*(interfaces|firewall|nat|service|protocols)\s*\{/m;
const braceOpener =
  /^(interfaces|system|service|protocols|firewall|nat|policy|vpn|high-availability|vrf|qos|container|load-balancing|pki)\s*\{\s*$/;
const braceComment = /^(\/\*|\*|#|\/\/)/;
const semicolonStatement = /;\s*(#.*|\/\*.*|\/\/.*)?$/;

/** A bounded brace sample needs an opener, a complete leaf and no statement ending in a semicolon. */
/* @ordinary-helper */
function looksLikeVyosBrace(lines: readonly string[], witness?: DetectionWitnessSink): boolean {
  let opener = -1;
  let leaf = -1;
  const last = lines.length - 1;
  for (let i = 0; i <= last; i++) {
    const line = lines[i] ?? '';
    const text = line.trim();
    if (!text || braceComment.test(text)) continue;
    if (semicolonStatement.test(text)) return false;
    if (braceOpener.test(line)) {
      if (opener < 0) opener = i;
    } else if (i < last && !text.endsWith('{') && !text.endsWith('}') && leaf < 0) {
      leaf = i;
    }
  }
  if (opener < 0 || leaf < 0) return false;
  /* @capture */ if (witness) {
    reportBraceLine(lines, opener, [(match) => match[1] + '-block', braceOpener], witness);
    reportSampleLine(lines, leaf, 'leaf-statement', witness);
  }
  return true;
}

export const vyosMarkers: readonly DetectionMarker[] = [
  {
    id: 'vyos/version-footer',
    vendorId,
    weight: compatibilityWeight(3),
    matches: ({ footer }, witness) => matchesPattern(footer, versionFooter, (match) => match[3] + '-footer', witness, 'footer'),
  },
  sampleMarker('vyos/set-specific', vendorId, 47, ...vyosSetPatterns),
  braceBlockMarker('vyos/service-contents', 48, ['service-block', /^\s*service\s*\{/], [
    (match) => match[1] ?? 'service', /(ssh|dhcp-server|dns|https|lldp)/,
  ]),
  braceBlockMarker('vyos/nat-rule', 49, ['nat-block', /^\s*nat\s*\{/], [
    'numbered-rule', /rule\s+\d+/,
  ], [(match) => match[1] + '-block', /(source|destination)\s*\{/]),
  braceBlockMarker('vyos/ethernet-block', 50, [
    'interfaces-block', /^\s*interfaces\s*\{/,
  ], ['ethernet-subblock', /ethernet\s+eth\d+\s*\{/]),
  {
    id: 'vyos/firewall-contents',
    vendorId,
    weight: compatibilityWeight(51),
    matches: ({ lines }, witness) => hasVyOSFirewallRuleBlock(lines, witness),
  },
  braceBlockMarker('vyos/ha-vrrp', 52, ['high-availability-block', /^\s*high-availability\s*\{/], ['vrrp-block', /vrrp\s*\{/]),
  braceBlockMarker('vyos/vpn-ipsec', 53, ['vpn-block', /^\s*vpn\s*\{/], ['site-to-site', /site-to-site/], ['ipsec-block', /ipsec\s*\{/]),
  braceBlockMarker('vyos/static-route-block', 54, ['protocols-block', /^\s*protocols\s*\{/], [
    'route-block', /route\s+[\d.\/]+\s*\{/,
  ], ['static-block', /static\s*\{/]),
  {
    id: 'vyos/brace-export-comment',
    vendorId,
    weight: compatibilityWeight(55),
    matches({ sample }, witness) {
      if (!exportComment.test(sample) || !exportBlock.test(sample)) return false;
      /* @capture */ if (witness) {
        matchesPattern(sample, exportComment, 'export-comment', witness);
        matchesPattern(sample, exportBlock, (match) => match[1] + '-block', witness);
      }
      return true;
    },
  },
  {
    id: 'vyos/brace-leaf-without-semicolon',
    vendorId,
    weight: compatibilityWeight(56),
    matches: ({ lines }, witness) => looksLikeVyosBrace(lines, witness),
  },
];
