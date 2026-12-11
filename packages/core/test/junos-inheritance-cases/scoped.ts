// Same Juniper CLI guide and section numbers as reference.ts. These are
// projections for the expansion step. Expected paths come from the guide.
export const scoped = [
  {
    absent: ['protocols bgp group wxyz preference 12', 'protocols bgp group wxyz preference 20', 'protocols bgp group wxyz out-delay 14', 'protocols bgp group wxyz out-delay 20'],
    title: '§9 first matching wildcard per field, before a later literal',
    brace: 'groups { G { protocols { bgp { group <*w*> { preference 11; } group <*x*> { preference 12; } group <*y*> { out-delay 13; } group <*z*> { out-delay 14; } group wxyz { preference 20; hold-time 20; out-delay 20; } } } } } protocols { bgp { group wxyz { apply-groups G; } } }',
    set: ['<*w*> preference 11', '<*x*> preference 12', '<*y*> out-delay 13', '<*z*> out-delay 14',
      'wxyz preference 20', 'wxyz hold-time 20', 'wxyz out-delay 20']
      .map((s) => 'set groups G protocols bgp group ' + s).join('\n') + '\nset protocols bgp group wxyz apply-groups G',
    expected: ['protocols bgp group wxyz preference 11', 'protocols bgp group wxyz out-delay 13', 'protocols bgp group wxyz hold-time 20'],
  },
  {
    title: '§12 matching ATM units retain separate local settings',
    brace: 'groups { G { interfaces { <at-*> { atm-options { vpi 0 { maximum-vcs 4; } } unit <*> { encapsulation atm-snap; point-to-point; family iso; } } } } } apply-groups G; interfaces { at-0/0/2 { unit 30 { vci 0.30; family inet { address 192.0.2.30/32; } } unit 40 { vci 0.40; family inet { address 192.0.2.40/32; } } } }',
    set: [
      'set groups G interfaces <at-*> atm-options vpi 0 maximum-vcs 4',
      'set groups G interfaces <at-*> unit <*> encapsulation atm-snap',
      'set groups G interfaces <at-*> unit <*> point-to-point',
      'set groups G interfaces <at-*> unit <*> family iso',
      'set apply-groups G',
      'set interfaces at-0/0/2 unit 30 vci 0.30',
      'set interfaces at-0/0/2 unit 30 family inet address 192.0.2.30/32',
      'set interfaces at-0/0/2 unit 40 vci 0.40',
      'set interfaces at-0/0/2 unit 40 family inet address 192.0.2.40/32',
    ].join('\n'),
    expected: [
      'interfaces at-0/0/2 atm-options vpi 0 maximum-vcs 4',
      ...[30, 40].flatMap((unit) => ['vci 0.' + unit, 'family inet address 192.0.2.' + unit + '/32',
        'encapsulation atm-snap', 'point-to-point', 'family iso'].map((field) => 'interfaces at-0/0/2 unit ' + unit + ' ' + field)),
    ],
  },
  {
    title: '§14 same group at three independently selected sites',
    brace: 'groups { G { interfaces { <xe-*> { gigether-options { flow-control; } } } protocols { bgp { group <*> { neighbor <*> { remove-private; } } } pim { interface <*> { version 1; } } } } } interfaces { xe-0/0/3 { apply-groups G; } } protocols { bgp { group edge { neighbor 192.0.2.5 { apply-groups G; } } } pim { interface xe-0/0/3.0 { apply-groups G; } } }',
    set: 'set groups G interfaces <xe-*> gigether-options flow-control\nset groups G protocols bgp group <*> neighbor <*> remove-private\nset groups G protocols pim interface <*> version 1\nset interfaces xe-0/0/3 apply-groups G\nset protocols bgp group edge neighbor 192.0.2.5 apply-groups G\nset protocols pim interface xe-0/0/3.0 apply-groups G',
    expected: ['interfaces xe-0/0/3 gigether-options flow-control', 'protocols bgp group edge neighbor 192.0.2.5 remove-private', 'protocols pim interface xe-0/0/3.0 version 1'],
  },
  {
    absent: ['interfaces t3-0/0/4 t3-options compatibility-mode larscom subrate 10'],
    title: '§15 scoped T3 replacement preserves unrelated global options',
    brace: 'groups { G { interfaces { <t3-*> { t3-options { compatibility-mode larscom subrate 10; idle-cycle-flag ones; } } } } H { interfaces { <t3-*> { t3-options { compatibility-mode kentrox; long-buildout; } } } } } apply-groups G; interfaces { t3-0/0/4 { apply-groups H; } }',
    set: 'set groups G interfaces <t3-*> t3-options compatibility-mode larscom subrate 10\nset groups G interfaces <t3-*> t3-options idle-cycle-flag ones\nset groups H interfaces <t3-*> t3-options compatibility-mode kentrox\nset groups H interfaces <t3-*> t3-options long-buildout\nset apply-groups G\nset interfaces t3-0/0/4 apply-groups H',
    expected: ['interfaces t3-0/0/4 t3-options compatibility-mode kentrox', 'interfaces t3-0/0/4 t3-options long-buildout', 'interfaces t3-0/0/4 t3-options idle-cycle-flag ones'],
  },
  {
    title: '§16 disjoint MPLS suffixes',
    brace: 'groups { G { protocols { mpls { label-switched-path <*-fast> { retry-timer 7; } label-switched-path <*-slow> { retry-timer 17; } } } } } apply-groups G; protocols { mpls { label-switched-path east-fast { to 192.0.2.1; } label-switched-path west-slow { to 192.0.2.2; } } }',
    set: 'set groups G protocols mpls label-switched-path <*-fast> retry-timer 7\nset groups G protocols mpls label-switched-path <*-slow> retry-timer 17\nset apply-groups G\nset protocols mpls label-switched-path east-fast to 192.0.2.1\nset protocols mpls label-switched-path west-slow to 192.0.2.2',
    expected: ['protocols mpls label-switched-path east-fast retry-timer 7', 'protocols mpls label-switched-path west-slow retry-timer 17'],
  },
  {
    title: '§7 child exclusion with sibling (model)',
    brace: 'groups { G { system { login { message hidden; } services { ssh; } } } } apply-groups G; system { login { apply-groups-except G; } }',
    set: 'set groups G system login message hidden\nset groups G system services ssh\nset apply-groups G\nset system login apply-groups-except G',
    expected: ['system services ssh'],
    absent: ['system login message hidden'],
  },
];
