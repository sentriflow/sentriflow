import {
  compatibilityWeight,
  matchesPattern,
  reportSampleLine,
  sampleMarker,
  type DetectionMarker,
  type DetectionPattern,
  type DetectionWitnessSink,
} from './detectionMarker';

const vendorId = 'nokia-sros';

/* @ordinary-pattern-list */
const nokiaMdCli: ReadonlyArray<readonly [id: string, pattern: RegExp]> = [
  ['configure-brace', /^configure\s*\{\s*$/],
  ['configuration-format-header', /^#\s*Configuration format version\b/],
  ['admin-state', /^\s*admin-state\s+(enable|disable)\s*$/],
  ['router-brace', /^\s*router\s+"[^"]+"\s*\{/],
  ['service-brace', /^\s*(service\s+)?(vprn|vpls|epipe|ies)\s+"[^"]+"\s*\{/],
  ['port-brace', /^\s*port\s+\d+\/\d+\/(c\d+\/)?\d+\s*\{/],
  ['card-or-mda-brace', /^\s*(card|mda)\s+\d+\s*\{/],
  ['sap-id', /^\s*sap\s+(\d+\/\d+\/\S+|lag-\d+):\d+/],
];

const quotedOpener = /^\s*[a-z][a-z0-9-]*\s+"[^"]+"\s*\{\s*$/;
const systemOpener = /^(\s*)system\s*\{\s*$/;
const quotedSystemName = /^\s*name\s+"[^"]*"\s*$/;

const junosMarkers: readonly RegExp[] = [
  /;\s*$/,
  /^##\s*Last (commit|changed)\b/,
  /^\s*unit\s+\d+\s*\{/,
  /^\s*family\s+(inet6?|iso|mpls|ethernet-switching)\b/,
];

interface SampleRange {
  readonly start: number;
  readonly end: number;
}

interface MdCliWitness extends SampleRange {
  readonly id: string;
  readonly system?: SampleRange;
}

/** Score SR OS-only lines against Junos lines, keeping the original strict majority. */
/* @ordinary-helper */
function looksLikeNokiaMdCli(lines: readonly string[], witness?: DetectionWitnessSink): boolean {
  let nokia = 0;
  let junos = 0;
  let systemIndent = -1;
  /* @capture */ let systemRange: SampleRange | undefined;
  /* @capture */ let offset = 0;
  /* @capture */ const contributors: MdCliWitness[] | undefined = witness ? [] : undefined;
  for (const line of lines) {
    /* @capture */ const lineStart = offset;
    /* @capture */ if (contributors) offset += line.length + 1;
    const indent = line.length - line.trimStart().length;
    if (systemIndent >= 0 && line.trim() && indent <= systemIndent) {
      systemIndent = -1;
      /* @capture */ systemRange = undefined;
    }
    const system = systemOpener.exec(line);
    if (system) {
      systemIndent = system[1]?.length ?? 0;
      /* @capture */ if (contributors) systemRange = { start: lineStart + indent, end: lineStart + line.trimEnd().length };
    }

    const explicit = nokiaMdCli.find(([, pattern]) => pattern.test(line));
    const quoted = !explicit && quotedOpener.test(line);
    const named = !explicit && !quoted && systemIndent >= 0 && quotedSystemName.test(line);
    if (explicit || quoted || named) {
      nokia++;
      /* @capture */ if (contributors) {
        const id = explicit?.[0] ?? (quoted ? 'quoted-key-brace' : 'quoted-name');
        contributors.push({
          id,
          start: lineStart + indent,
          end: lineStart + line.trimEnd().length,
          system: named ? systemRange : undefined,
        });
      }
    } else if (junosMarkers.some((pattern) => pattern.test(line))) {
      junos++;
    }
  }

  if (nokia <= junos) return false;
  /* @capture */ if (witness && contributors) {
    // The earliest winning quorum is sufficient. Retain the opener when a
    // quoted system name contributes a vote.
    const reportedSystems = new Set<number>();
    for (const { id, start, end, system } of contributors.slice(0, junos + 1)) {
      if (system && !reportedSystems.has(system.start)) {
        reportedSystems.add(system.start);
        witness('system-brace', 'sample', system.start, system.end);
      }
      witness(id, 'sample', start, end);
    }
  }
  return true;
}

function pairedSampleMarker(
  id: string,
  rank: number,
  [firstId, first]: DetectionPattern,
  [secondId, second]: DetectionPattern,
): DetectionMarker {
  return {
    id,
    vendorId,
    weight: compatibilityWeight(rank),
    matches({ sample }, witness) {
      if (!first.test(sample) || !second.test(sample)) return false;
      /* @capture */ if (witness) {
        matchesPattern(sample, first, firstId, witness);
        matchesPattern(sample, second, secondId, witness);
      }
      return true;
    },
  };
}

/** The classic helpers reset on an unindented, nonblank line after trying its body predicate. */
function indentedBlockMarker(
  id: string,
  rank: number,
  [openerId, opener]: DetectionPattern,
  [bodyId, body]: readonly [id: string, pattern: RegExp],
): DetectionMarker {
  return {
    id,
    vendorId,
    weight: compatibilityWeight(rank),
    matches({ lines }, witness) {
      let block = -1;
      for (const [index, line] of lines.entries()) {
        if (opener.test(line)) {
          block = index;
          continue;
        }
        if (block < 0) continue;
        if (body.test(line)) {
          /* @capture */ if (witness) {
            const header = lines[block] ?? '';
            const matchedOpener = typeof openerId === 'function' ? opener.exec(header) : null;
            if (typeof openerId === 'string') reportSampleLine(lines, block, openerId, witness);
            else if (matchedOpener) reportSampleLine(lines, block, openerId(matchedOpener), witness);
            reportSampleLine(lines, index, bodyId, witness);
          }
          return true;
        }
        if (line.trim() && !/^\s/.test(line)) block = -1;
      }
      return false;
    },
  };
}

export const nokiaSrosMarkers: readonly DetectionMarker[] = [
  sampleMarker(
    'nokia-sros/full-context-or-timos', vendorId, 2,
    ['full-context-path', /^[ \t]*\/configure\s+\S/m],
    ['timos-header', /^#\s*TiMOS-/m],
  ),
  {
    id: 'nokia-sros/md-cli-structure',
    vendorId,
    weight: compatibilityWeight(4),
    matches: ({ lines }, witness) => looksLikeNokiaMdCli(lines, witness),
  },
  pairedSampleMarker('nokia-sros/configure-router', 132, ['configure', /^configure$/m], ['router', /^\s+router\s+"?[^"]*"?\s*$/m]),
  indentedBlockMarker('nokia-sros/port-admin-state', 133, ['port-id', /^port\s+\d+\/\d+\/\d+/], ['admin-state', /admin-state/]),
  indentedBlockMarker('nokia-sros/router-interface', 134, [
    (match) => match[1] ? 'named-router' : 'router', /^\s+router\s*(".*")?$/,
  ], ['quoted-interface', /interface\s+"[^"]+"/]),
  indentedBlockMarker('nokia-sros/system-name', 135, ['system', /^\s+system\s*$/], ['quoted-name', /name\s+"[^"]+"/]),
  sampleMarker('nokia-sros/named-service', vendorId, 136, [
    'nokia-sros/named-service', /^\s+(vpls|vprn|epipe|ies)\s+\d+\s+(name|customer)/m,
  ]),
  sampleMarker('nokia-sros/sap-port', vendorId, 137, ['sap-port-and-vlan', /^\s+sap\s+\d+\/\d+\/\d+:\d+/m]),
  sampleMarker('nokia-sros/quoted-lsp', vendorId, 138, ['nokia-sros/quoted-lsp', /^\s+lsp\s+"[^"]+"\s*$/m]),
  sampleMarker('nokia-sros/echo', vendorId, 139, ['nokia-sros/echo', /^echo\s+"[^"]*"$/m]),
  sampleMarker('nokia-sros/classic-admin-state', vendorId, 140, [
    (match) => 'admin-state-' + match[1], /^\s+admin-state\s+(enable|disable)/m,
  ]),
  pairedSampleMarker('nokia-sros/policy-statement', 141, [
    'policy-options', /^policy-options$/m,
  ], ['quoted-policy-statement', /^\s+policy-statement\s+"[^"]+"/m]),
  pairedSampleMarker('nokia-sros/ip-filter', 142, ['filter', /^\s*filter\s*$/m], ['ip-filter-id', /^\s+ip-filter\s+\d+/m]),
  sampleMarker('nokia-sros/exit-all', vendorId, 143, ['nokia-sros/exit-all', /^exit\s+all$/m]),
  indentedBlockMarker('nokia-sros/card-mda', 144, ['card-id', /^card\s+\d+/], ['mda-id', /mda\s+\d+/]),
  pairedSampleMarker('nokia-sros/log-settings', 145, ['log', /^log$/m], [
    (match) => match[1] ?? 'log-setting', /^\s+(log-id|syslog|snmp-trap-group)\s+\d+/m,
  ]),
  indentedBlockMarker('nokia-sros/bgp-group', 146, ['bgp', /^\s+bgp\s*$/], ['quoted-group', /group\s+"[^"]+"/]),
];
