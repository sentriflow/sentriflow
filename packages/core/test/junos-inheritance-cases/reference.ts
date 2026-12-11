// Juniper, Junos OS CLI guide. Each number below links to a section of
// https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/configuration-groups-usage.html#ariaid-titleN
// Synthetic inputs and hand-transcribed paths. "model" cases are deductions
// from documented behavior, not captures of those specific commands.
export interface Reference {
  title: string;
  brace: string;
  set: string;
  paths: string[];
}

export const references: Reference[] = [
  {
    title: '§2 inheritance model: group-only authentication (model, no direct transcript)',
    brace: 'groups { base { system { authentication-order password; } } } apply-groups base;',
    set: 'set groups base system authentication-order password\nset apply-groups base',
    paths: ['system authentication-order password'],
  },
  {
    title: '§6–7 SNMP named member, source and local siblings',
    brace: 'groups { G { snmp { contact Ops; community example { authorization read-only; } } } } apply-groups G; snmp { location Branch; }',
    set: 'set groups G snmp contact Ops\nset groups G snmp community example authorization read-only\nset apply-groups G\nset snmp location Branch',
    paths: ['snmp location Branch', 'snmp contact Ops', 'snmp community example authorization read-only'],
  },
  {
    title: '§11 bracketed SNMP list keeps the local interface first',
    brace: 'groups { G { snmp { interface so-1/1/3.0; } } } apply-groups G; snmp { interface so-0/0/2.0; }',
    set: 'set groups G snmp interface so-1/1/3.0\nset apply-groups G\nset snmp interface so-0/0/2.0',
    paths: ['snmp interface [ so-0/0/2.0 so-1/1/3.0 ]'],
  },
  {
    title: '§11 unbracketed name servers put inherited members first',
    brace: 'groups { G { system { name-server { 192.0.2.100; 192.0.2.200; } } } } apply-groups G; system { name-server { 192.0.2.1; 192.0.2.2; } }',
    set: 'set groups G system name-server 192.0.2.100\nset groups G system name-server 192.0.2.200\nset apply-groups G\nset system name-server 192.0.2.1\nset system name-server 192.0.2.2',
    paths: ['system name-server 192.0.2.100', 'system name-server 192.0.2.200', 'system name-server 192.0.2.1', 'system name-server 192.0.2.2'],
  },
  {
    title: '§3 interface application follows its full hierarchy',
    brace: 'groups { G { interfaces { ge-0/0/4 { unit 0 { family inet { mtu 1420; } } } } } } interfaces { ge-0/0/4 { apply-groups G; unit 0 { family inet { address 192.0.2.8/24; } } } }',
    set: 'set groups G interfaces ge-0/0/4 unit 0 family inet mtu 1420\nset interfaces ge-0/0/4 apply-groups G\nset interfaces ge-0/0/4 unit 0 family inet address 192.0.2.8/24',
    paths: ['interfaces ge-0/0/4 unit 0 family inet address 192.0.2.8/24', 'interfaces ge-0/0/4 unit 0 family inet mtu 1420'],
  },
  {
    title: '§5 group order wins over declaration order and allows fallback (model)',
    brace: 'groups { B { system { host-name second; domain-name example.org; } } A { system { host-name first; } } } apply-groups [ A B ];',
    set: 'set groups B system host-name second\nset groups B system domain-name example.org\nset groups A system host-name first\nset apply-groups A\nset apply-groups B',
    paths: ['system host-name first', 'system domain-name example.org'],
  },
  {
    title: '§5 and §15 local over nearer over outer (model)',
    brace: 'groups { A { system { host-name outer; domain-name outer.example; } } B { system { host-name inner; domain-name inner.example; } } } apply-groups A; system { apply-groups B; host-name local; }',
    set: 'set groups A system host-name outer\nset groups A system domain-name outer.example\nset groups B system host-name inner\nset groups B system domain-name inner.example\nset apply-groups A\nset system apply-groups B\nset system host-name local',
    paths: ['system host-name local', 'system domain-name inner.example'],
  },
  {
    title: '§14 repeated scoped application takes only matching branches (model)',
    brace: 'groups { G { system { host-name edge; } snmp { contact Ops; } } unused { system { domain-name example.org; } } } system { apply-groups G; } snmp { apply-groups G; }',
    set: 'set groups G system host-name edge\nset groups G snmp contact Ops\nset groups unused system domain-name example.org\nset system apply-groups G\nset snmp apply-groups G',
    paths: ['system host-name edge', 'snmp contact Ops'],
  },
  {
    title: 'deactivate and protect command references: inactive leaves do not apply, protected values remain active',
    brace: 'groups { G { system { inactive: host-name off; protect: domain-name example.org; } } } apply-groups G;',
    set: 'set groups G system host-name off\ndeactivate groups G system host-name\nset groups G system domain-name example.org\nprotect groups G system domain-name\nset apply-groups G',
    paths: ['system domain-name example.org'],
  },
];

// Security paths exercise the same §2 inheritance model as the group-only
// example above. These are product projections, not vendor transcripts.
references.push({
  title: '§2 service, authentication, Internet options, console and banner paths (model)',
  brace: 'groups { G { system { services { ssh { root-login deny; } } root-authentication { encrypted-password EXAMPLE; } login { message "Lab only"; } internet-options { no-source-quench; tcp-drop-synfin-set; } ports { console { log-out-on-disconnect; } } radius-server { 192.0.2.3 { secret EXAMPLE; } } authentication-order radius; } } } apply-groups G;',
  set: [
    'services ssh root-login deny', 'root-authentication encrypted-password EXAMPLE', 'login message "Lab only"',
    'internet-options no-source-quench', 'internet-options tcp-drop-synfin-set', 'ports console log-out-on-disconnect',
    'radius-server 192.0.2.3 secret EXAMPLE', 'authentication-order radius',
  ].map((line) => 'set groups G system ' + line).join('\n') + '\nset apply-groups G',
  paths: [
    'system services ssh root-login deny', 'system root-authentication encrypted-password EXAMPLE',
    'system login message "Lab only"', 'system internet-options no-source-quench', 'system internet-options tcp-drop-synfin-set',
    'system ports console log-out-on-disconnect', 'system radius-server 192.0.2.3 secret EXAMPLE',
    'system authentication-order radius',
  ],
});
