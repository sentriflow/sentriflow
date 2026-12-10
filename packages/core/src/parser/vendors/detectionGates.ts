import { NVUE_STARTUP_YAML } from './cumulus-linux';

/**
 * PAN-OS XML (running-config.xml, `show config running` in XML, XML API
 * output): the `<config ... urldb=...>` root, the firewall's own device entry,
 * or elements no other platform's XML uses.
 */
export const PANOS_XML_MARKERS: readonly RegExp[] = [
  /<config\s[^>]*\b(urldb|detail-version)=/,
  /<entry\s+name=["']localhost\.localdomain["']/,
  /<(deviceconfig|mgt-config|rulebase|pre-rulebase|post-rulebase|device-group|template-stack)[\s/>]/,
];

/**
 * Platforms that are recognised but have no schema yet. They must never be
 * silently parsed as Cisco IOS.
 */
export const UNSUPPORTED_PLATFORMS: ReadonlyArray<{ name: string; patterns: readonly RegExp[] }> = [
  {
    name: 'Cisco ASA',
    patterns: [
      /^:?\s*ASA\s+Version\s+\d/m,
      /^\s*nameif\s+\S+\s*$/m,
      /^\s*security-level\s+\d+\s*$/m,
      /^\s*(same-security-traffic|object-group\s+(network|service|protocol|icmp-type)\s+\S+)/m,
    ],
  },
  {
    name: 'Juniper JunOS XML',
    patterns: [/^\s*(<\?xml[^>]*>\s*)?<(rpc-reply|configuration)[\s>]/, /\bxmlns:junos=/],
  },
  {
    name: 'Cisco IOS-XR',
    patterns: [
      /^!!\s*IOS\s+XR/m,
      /^\s*interface\s+(Hu|Te|Fo|TenGigE|HundredGigE|FortyGigE|TwentyFiveGigE|GigabitEthernet|MgmtEth|Bundle-Ether)\S*\d+\/\d+\/\d+\/\d+/m,
      /^\s*end-policy\s*$/m,
      /^\s*end-set\s*$/m,
      /^\s*(xml agent|netconf-yang agent)\b/m,
      // Headers and prompts: RANCID content type, `!!` change header, RP/0/RSP0/CPU0: prompt
      /^!RANCID-CONTENT-TYPE:\s*cisco-xr\b/im,
      /^!!\s*Last configuration change\b/m,
      /^RP\/\d+\/R?S?P\d+\/CPU\d+:/m,
      // Statements IOS spells differently (`ip route`, `ip access-list`, `ip address`)
      /^router\s+static\s*$/m,
      /^ipv4\s+access-list\s+\S+/m,
      /^\s+ipv4\s+address\s+\d/m,
      // Routing policy language: a route-policy has no permit/deny (unlike Huawei VRP)
      /^route-policy\s+[^\s(]+(\(.*\))?\s*$/m,
      /^\s+route-policy\s+\S+\s+(in|out)\s*$/m,
      /^((prefix|community|large-community|as-path|rd)-set|extcommunity-set\s+(rt|soo|opaque))\s+\S+\s*$/m,
      /^interface\s+(MgmtEth\d+\/R?S?P\d+\/CPU\d+\/\d+|Bundle-Ether\d+)/m,
      /^ssh\s+server\s+v2\b/m, // not `ssh server vrf` (also AOS-CX)
      /^\s+group\s+(root-lr|root-system|cisco-support)\s*$/m,
      // `import route-target` with the values on the following lines (IOS: `route-target import 1:1`)
      /^\s+(import|export)\s+route-target\s*$/m,
    ],
  },
  {
    // Dell Networking OS9 (Force10 FTOS) statements; its other statements
    // read as IOS. Source: Dell Command Line Reference Guide for the S4048-ON
    // System, release 9.14.2.6 (June 2020): `boot system stack-unit
    // {stack-unit-number | all}` (p. 58, and the `show running-config`
    // example on p. 78), `stack-unit [stack-number] provision
    // {model-identifier}` (p. 1548) and `interface fortyGigE 1/49`, with a
    // space before slot/port (p. 692).
    name: 'Dell EMC Networking OS9',
    patterns: [
      /^boot\s+system\s+stack-unit\s+(?:\d+|all)\b/m,
      /^stack-unit\s+\d+\s+provision\b/m,
      /^interface\s+fortyGigE\s+\d+\/\d+/m,
    ],
  },
  {
    name: 'Cumulus Linux NVUE startup.yaml (export it with "nv config show -o commands")',
    patterns: [NVUE_STARTUP_YAML],
  },
];

/** Strong Cisco IOS / IOS-XE markers (not shared with other supported vendors) */
export const IOS_STRONG_PATTERNS: readonly RegExp[] = [
  /^Building configuration\.\.\./m,
  /^Current configuration\s*:/m,
  /^service\s+(timestamps|password-encryption|call-home|compress-config)\b/m,
  /^version\s+1[0-7]\.\d+/m,
  /^boot-start-marker/m,
  /^license\s+(udi|boot)\b/m,
  /^line\s+(vty|con|aux)\s+\d+/m,
  /^interface\s+(GigabitEthernet|FastEthernet|TenGigabitEthernet|Loopback|Serial|Port-channel)\d+/m,
  /^router\s+(ospf|eigrp|bgp|rip)\s+\d+/m,
];

/** Weak, generic IOS-like markers (also common in other CLIs) */
export const IOS_WEAK_PATTERNS: readonly RegExp[] = [
  /^hostname\s+\S+/m,
  /^interface\s+\S+/m,
  /^ip\s+(route|address|routing|access-list|domain|name-server)\b/m,
  /^(enable\s+(secret|password)|no\s+ip\s+domain|access-list\s+\d+)/m,
  /^\s*(switchport|no\s+shutdown|shutdown)\s*$/m,
];
