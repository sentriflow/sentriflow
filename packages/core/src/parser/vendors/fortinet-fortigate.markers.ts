import {
  compatibilityWeight, matchesPattern, reportSamplePattern, sampleMarker,
  type DetectionInput, type DetectionMarker, type DetectionWitnessSink,
} from './detectionMarker';

const vendorId = 'fortinet-fortigate';
const configStart = /^config\s+\S+/;
const editLine = /^\s+edit\s+/;
const nextLine = /^\s+next$/;
const setLine = /^\s+set\s+\S+/;
const endLine = /^end$/;
const endInSample = /^end$/m;

/** The legacy bounded edit/next walk keeps its edit until an end line. */
/* @ordinary-helper */
function hasEditNext({ lines }: DetectionInput, witness?: DetectionWitnessSink): boolean {
  let config = -1;
  let edit = -1;
  /* @capture */ let editConfig = -1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (configStart.test(line)) config = i;
    if (config >= 0 && editLine.test(line) && edit < 0) {
      edit = i;
      /* @capture */ if (witness) editConfig = config;
    }
    if (nextLine.test(line) && edit >= 0) {
      /* @capture */ if (witness) {
        reportSamplePattern(lines, editConfig, ['config', configStart], witness);
        reportSamplePattern(lines, edit, ['edit', editLine], witness);
        reportSamplePattern(lines, i, ['next', nextLine], witness);
      }
      return true;
    }
    if (endLine.test(line)) {
      config = -1;
      edit = -1;
    }
  }
  return false;
}

/** The legacy end check is independent of where the first config/set pair stands. */
/* @ordinary-helper */
function hasSetEnd({ lines, sample }: DetectionInput, witness?: DetectionWitnessSink): boolean {
  let config = -1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (configStart.test(line)) config = i;
    if (config >= 0 && setLine.test(line)) {
      if (!endInSample.test(sample)) return false;
      /* @capture */ if (witness) {
        reportSamplePattern(lines, config, ['config', configStart], witness);
        reportSamplePattern(lines, i, ['set', setLine], witness);
        matchesPattern(sample, endInSample, 'end', witness);
      }
      return true;
    }
    if (endLine.test(line)) config = -1;
  }
  return false;
}

export const fortinetFortiGateMarkers: readonly DetectionMarker[] = [
  sampleMarker(
    'fortinet-fortigate/system-block',
    vendorId,
    29,
    ['fortinet-fortigate/system-block', /^config\s+system\s+(global|interface|admin|dns|ntp|ha|settings)/m],
  ),
  sampleMarker(
    'fortinet-fortigate/firewall-block',
    vendorId,
    30,
    ['fortinet-fortigate/firewall-block', /^config\s+firewall\s+(policy|address|addrgrp|service|vip|ippool)/m],
  ),
  sampleMarker(
    'fortinet-fortigate/vpn-block',
    vendorId,
    31,
    ['fortinet-fortigate/vpn-block', /^config\s+vpn\s+(ipsec|ssl)/m],
  ),
  sampleMarker(
    'fortinet-fortigate/router-block',
    vendorId,
    32,
    ['fortinet-fortigate/router-block', /^config\s+router\s+(static|bgp|ospf|policy|rip|access-list|prefix-list|route-map)/m],
  ),
  sampleMarker(
    'fortinet-fortigate/inspection-block',
    vendorId,
    33,
    ['fortinet-fortigate/inspection-block', /^config\s+(antivirus|webfilter|ips|application|dlp|spamfilter|emailfilter|dnsfilter|waf|voip)\s+/m],
  ),
  sampleMarker(
    'fortinet-fortigate/user-block',
    vendorId,
    34,
    ['fortinet-fortigate/user-block', /^config\s+user\s+(local|group|ldap|radius|tacacs|fsso)/m],
  ),
  sampleMarker(
    'fortinet-fortigate/log-block',
    vendorId,
    35,
    ['fortinet-fortigate/log-block', /^config\s+log\s+(syslogd|fortianalyzer|disk|memory)/m],
  ),
  { id: 'fortinet-fortigate/config-edit-next', vendorId, weight: compatibilityWeight(36), matches: hasEditNext },
  { id: 'fortinet-fortigate/config-set-end', vendorId, weight: compatibilityWeight(37), matches: hasSetEnd },
];
