// packages/rules-default/test/defects/cisco-ios.test.ts
// Cisco IOS management, secrets and SNMP rules:
// enable secret types, local users without a credential, the SSH version,
// IP source routing, the dangerous-services list, login banner delimiters,
// SNMPv3 security levels and read-write communities. Each rule has a
// reproduction config; the other cases pin the fixed behaviour around it.

import { defectSuite, type DefectCase } from './cases';

// ---- Reproduction configs ---------------------------------------------------

const NO_ENABLE_AT_ALL = `hostname R1
username admin privilege 15 secret 9 $9$abc
`;
const ENABLE_SECRET_5 = `hostname R1
enable secret 5 $1$abcd$abcdefghijklmnopqrstu.
`;
const BOTH = `hostname R1
enable secret 9 $9$abc
enable password 7 0822455D0A16
`;
const NOPASSWORD = `username admin privilege 15 nopassword
`;
const NO_CREDENTIAL = `username guest privilege 1
`;
const NO_VERSION_LINE = `version 15.2
hostname R1
ip ssh time-out 60
`;
const DEFAULT_ON = `version 15.2
hostname R1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
`;
const SVC_DEFAULTS = `hostname R1
`;
const CALL_HOME = `service call-home
`;
const GLUED = `banner login ^CIOS-XE 17.3 router^C
`;
const GROUP_NAMED_PRIV = `snmp-server group priv v3 noauth
snmp-server user alice priv v3
`;
const NOAUTH_USER = `snmp-server user alice NOAUTHGRP v3
`;
const GROUP_ONLY_NOAUTH = `snmp-server group NMS v3 noauth
`;
const RW_PREFIXED_NAME = `snmp-server community rwatcher RO
`;
const VIEW_RW = `snmp-server community abc view RWVIEW RO
`;

const cases: DefectCase[] = [
    // ---- NET-AAA-003: enable secret types ----------------------------------
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'enable-secret-5', config: ENABLE_SECRET_5, expect: { fail: 1, level: 'warning', message: /type 5/, lines: [1] } },
    {
        rule: 'NET-AAA-003',
        vendor: 'cisco',
        name: 'enable secret 4 is an error',
        config: 'hostname R1\nenable secret 4 Rv4kArhts7yA2xd8BD2YTVbts\n',
        expect: { fail: 1, level: 'error', message: /type 4/, lines: [1] },
    },
    {
        rule: 'NET-AAA-003',
        vendor: 'cisco',
        name: 'enable secret 9 passes',
        config: 'hostname R1\nenable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\n',
        expect: 'pass',
    },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'enable secret 8 passes', config: 'hostname R1\nenable secret 8 $8$dsYGNam3K1SIJO$7nv/35M/qr6t.dVc7UY9zrJDWRVqncHub1PE9UlMQFs\n', expect: 'pass' },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'no-enable-at-all', config: NO_ENABLE_AT_ALL, expect: 'silent' },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'both: the type 7 enable password still fails', config: BOTH, expect: { fail: 1, level: 'error', lines: [2], message: /type 7/ } },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'algorithm-type scrypt passes', config: 'enable algorithm-type scrypt secret example-secret\n', expect: 'pass' },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'algorithm-type sha256 passes', config: 'enable algorithm-type sha256 secret example-secret\n', expect: 'pass' },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'algorithm-type md5 is type 5', config: 'enable algorithm-type md5 secret example-secret\n', expect: { fail: 1, level: 'warning', message: /type 5/ } },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'a level before the type is skipped', config: 'enable secret level 5 5 $1$abcd$abcdefghijklmnopqrstu.\n', expect: { fail: 1, level: 'warning', message: /type 5/ } },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'upper-case keywords are read', config: 'ENABLE SECRET 4 Rv4kArhts7yA2xd8BD2YTVbts\n', expect: { fail: 1, level: 'error' } },
    {
        rule: 'NET-AAA-003',
        vendor: 'cisco',
        name: 'a cleartext enable secret passes and says the stored type depends on the release',
        config: 'enable secret example-secret\n',
        expect: { pass: true, message: /depends on the release/ },
    },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'enable secret 0 is cleartext', config: 'enable secret 0 example-secret\n', expect: { pass: true, message: /depends on the release/ } },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'a single word after secret is the value, not a type', config: 'enable secret 4\n', expect: { pass: true, message: /clear text/ } },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'type 9 pass message names the type', config: 'enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\n', expect: { pass: true, message: /^Enable secret uses type 9\.$/ } },
    { rule: 'NET-AAA-003', vendor: 'cisco', name: 'enable password still fails', config: 'enable password example-secret\n', expect: { fail: 1, level: 'error' } },

    // ---- NET-SEC-004: nopassword and users with no credential ---------------
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'nopassword', config: NOPASSWORD, expect: { fail: 1, level: 'error', message: /nopassword/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'no-credential', config: NO_CREDENTIAL, expect: { fail: 1, level: 'warning', message: /neither/ } },
    {
        rule: 'NET-SEC-004',
        vendor: 'cisco',
        name: 'a credential on another line of the same user counts',
        config: 'username ops privilege 15\nusername ops secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\n',
        expect: 'pass',
    },
    {
        rule: 'NET-SEC-004',
        vendor: 'cisco',
        name: 'a credential of another user does not count',
        config: 'username ops privilege 15\nusername other secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\n',
        expect: { fail: 1, level: 'warning', lines: [0] },
    },
    {
        rule: 'NET-SEC-004',
        vendor: 'cisco',
        name: 'a user with two lines and no credential is reported once, at its first line',
        config: 'username ops privilege 15\nusername ops autocommand show users\n',
        expect: { fail: 1, level: 'warning', lines: [0] },
    },
    {
        rule: 'NET-SEC-004',
        vendor: 'cisco',
        name: 'nopassword on a continuation line is still an error',
        config: 'username ops privilege 15\nusername ops nopassword\n',
        expect: { fail: 1, level: 'error', lines: [1] },
    },
    {
        rule: 'NET-SEC-004',
        vendor: 'cisco',
        name: 'an SSH public-key chain entry is not an account line',
        config: 'username ops secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\nip ssh pubkey-chain\n username ops\n  key-hash ssh-rsa 0123456789ABCDEF0123456789ABCDEF\n',
        expect: 'no-failure',
    },
    {
        rule: 'NET-SEC-004',
        vendor: 'cisco',
        name: 'secret inside an autocommand is not a credential',
        config: 'hostname R1\nusername ops privilege 15 autocommand show secret\n',
        expect: { fail: 1, level: 'warning', message: /neither/ },
    },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'a view named secret is not a credential', config: 'hostname R1\nusername ops view secret\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'sshkey inside an autocommand is not a credential', config: 'username ops autocommand sshkey\n', expect: { fail: 1, level: 'warning' } },
    {
        rule: 'NET-SEC-004',
        vendor: 'cisco',
        name: 'a password value spelled nopassword is a cleartext password',
        config: 'username admin password 0 nopassword\n',
        // The plaintext-password message, not the "nopassword" one.
        expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "admin"/ },
    },
    // Attributes before the credential (Cisco "username" syntax): an attribute
    // that takes a value skips it, any other word is a flag, so no attribute
    // hides a credential after it.
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'access-class before a cleartext password', config: 'hostname R1\nusername u access-class 10 password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'access-class before a secret', config: 'hostname R1\nusername u access-class 10 secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\n', expect: { pass: true, message: /"secret"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'nohangup before a secret', config: 'hostname R1\nusername u nohangup secret 5 $1$abcd$abcdefghijklmnopqrstu.\n', expect: { pass: true, message: /"secret"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'noescape and nohangup before a type 7 password', config: 'hostname R1\nusername u noescape nohangup password 7 0822455D0A16\n', expect: { fail: 1, level: 'error', message: /type 7/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'a view named secret, then a cleartext password', config: 'hostname R1\nusername u view secret password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'noescape before nopassword, then an autocommand', config: 'hostname R1\nusername u noescape nopassword autocommand show version\n', expect: { fail: 1, level: 'error', message: /"nopassword"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'a credential word after autocommand is not read', config: 'hostname R1\nusername u autocommand show running-config | include secret\n', expect: { fail: 1, level: 'warning', message: /neither/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'one-time before a secret', config: 'hostname R1\nusername u privilege 15 one-time secret 0 example-secret\n', expect: { pass: true, message: /"secret"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'one-time before a cleartext password', config: 'hostname R1\nusername u one-time password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'callback-line with tty and a range before a password', config: 'hostname R1\nusername u callback-line tty 2 7 password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    // A value-taking attribute never takes a credential keyword followed by its value as its own value,
    // so a missing value (invalid syntax) does not hide the credential after it.
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'callback-line without tty before a password', config: 'hostname R1\nusername u callback-line 2 password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'callback-line tty with the line number missing before a password', config: 'hostname R1\nusername u callback-line tty password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'callback-line with the line number missing before a password', config: 'hostname R1\nusername u callback-line password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'callback-line tty with the line number missing before nopassword', config: 'hostname R1\nusername u callback-line tty nopassword\n', expect: { fail: 1, level: 'error', message: /"nopassword"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'privilege with the level missing before a password', config: 'hostname R1\nusername u privilege password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'privilege with the level missing before a secret', config: 'hostname R1\nusername u privilege secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\n', expect: { pass: true, message: /"secret"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'aaa without attribute list before a password', config: 'hostname R1\nusername u aaa password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'a bare aaa has no credential', config: 'hostname R1\nusername u aaa\n', expect: { fail: 1, level: 'warning', message: /^Local user "u" has neither/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'a user named lawful-intercept with a cleartext password', config: 'hostname R1\nusername lawful-intercept password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "lawful-intercept"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'a user named lawful-intercept with a secret', config: 'hostname R1\nusername lawful-intercept secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\n', expect: { pass: true, message: /"secret"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'a user named lawful-intercept after the keyword', config: 'hostname R1\nusername lawful-intercept lawful-intercept password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "lawful-intercept"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'an AAA attribute list named secret is not a credential', config: 'hostname R1\nusername u aaa attribute list secret\n', expect: { fail: 1, level: 'warning', message: /neither/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'role and common-criteria-policy values are skipped', config: 'hostname R1\nusername u role secret common-criteria-policy password\n', expect: { fail: 1, level: 'warning', message: /neither/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'lawful-intercept comes before the user name', config: 'hostname R1\nusername lawful-intercept u privilege 15 password 0 example-secret\n', expect: { fail: 1, level: 'error', message: /^Plaintext password detected in username "u"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'algorithm-type before secret is skipped', config: 'username ops privilege 15 algorithm-type scrypt secret example-secret\n', expect: { pass: true, message: /"secret"/ } },
    { rule: 'NET-SEC-004', vendor: 'cisco', name: 'cleartext password still fails', config: 'username ops password example-secret\n', expect: { fail: 1, level: 'error' } },
    {
        rule: 'NET-SEC-004',
        vendor: 'nxos',
        name: 'NX-OS: a password line and a passphrase line of the same user pass',
        config: 'username admin password 5 $5$KDBFOJ$abcdefghijklmnopqrstuvwxyz role network-admin\nusername admin passphrase lifetime 99999 warntime 14 gracetime 3\n',
        expect: 'no-failure',
    },
    {
        rule: 'NET-SEC-004',
        vendor: 'nxos',
        name: 'NX-OS: an SSH key on another line is a credential',
        config: 'username ops role network-operator\nusername ops sshkey ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQexample\n',
        expect: 'no-failure',
    },

    {
        rule: 'NET-SEC-004',
        vendor: 'nxos',
        name: 'NX-OS: a one-line sshkey user passes with a message about its key',
        config: 'username ops sshkey ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQexample\n',
        expect: { pass: true, message: /logs in with an SSH key/ },
    },

    // ---- CISCO-MGMT-004: SSH version 2 ------------------------------------
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'no-version-line', config: NO_VERSION_LINE, expect: { fail: 1, level: 'error', absent: true, lines: [0] } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'ip ssh version 2 passes', config: 'hostname R1\nip ssh version 2\n', expect: 'pass' },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'no SSH in use', config: 'hostname R1\n', expect: 'no-failure' },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'ip ssh version 1 is an error at its line', config: 'hostname R1\nip ssh version 1\n', expect: { fail: 1, level: 'error', absent: false, lines: [1] } },
    {
        rule: 'CISCO-MGMT-004',
        vendor: 'cisco',
        name: 'a VTY line that accepts SSH is SSH in use',
        config: 'version 15.2\nhostname R1\nline vty 0 4\n transport input  telnet\tSSH\n',
        expect: { fail: 1, level: 'error', absent: true },
    },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input all is SSH in use', config: 'version 15.2\nhostname R1\nline vty 0 4\n transport input all\n', expect: { fail: 1, level: 'error', absent: true, lines: [0] } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input all with ip ssh version 2 passes', config: 'hostname R1\nip ssh version 2\nline vty 0 4\n transport input all\n', expect: 'pass' },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input ssh telnet, either order', config: 'version 15.2\nhostname R1\nline vty 0 4\n transport input ssh telnet\nline vty 5 15\n transport input telnet ssh\n', expect: { fail: 1, level: 'error', absent: true } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input none is not SSH in use', config: 'hostname R1\nline vty 0 4\n transport input none\n', expect: 'silent' },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'crypto key generate is SSH in use', config: 'version 15.2\nhostname R1\ncrypto key generate rsa modulus 2048\n', expect: { fail: 1, level: 'error', absent: true } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'a VTY line with telnet only is not SSH in use', config: 'hostname R1\nline vty 0 4\n transport input telnet\n', expect: 'no-failure' },
    {
        rule: 'CISCO-MGMT-004',
        vendor: 'cisco',
        name: 'IOS XE 17.10 and later do not run SSH 1.99',
        config: 'version 17.12\nhostname R1\nip ssh time-out 60\n',
        expect: { pass: true, message: /17\.10/ },
    },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'IOS XE 17.9 still runs SSH 1.99', config: 'version 17.9\nhostname R1\nip ssh time-out 60\n', expect: { fail: 1, level: 'error', absent: true } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'a fragment is not judged absent', config: 'ip ssh time-out 60\n', expect: 'no-failure' },
    // The missing line is an IOS default: it is reported only with an IOS marker.
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'a hostname without an IOS marker is not judged absent', config: 'hostname R1\nip ssh time-out 60\n', expect: { pass: true, message: /^Not judged for the missing line: no "version", "boot-start-marker" or "service timestamps" line/ } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'a Dell OS10 style export guessed as IOS is not judged absent', config: '! Version 10.5.2.3\nhostname os10-leaf1\nip ssh server enable\ninterface ethernet1/1/1\n no shutdown\n', expect: { pass: true, message: /^Not judged/ } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'boot-start-marker is an IOS marker', config: 'hostname R1\nboot-start-marker\nboot-end-marker\nip ssh time-out 60\n', expect: { fail: 1, level: 'error', absent: true, lines: [0] } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'ip ssh version 1 is an error without an IOS marker too', config: 'ip ssh version 1\n', expect: { fail: 1, level: 'error', absent: false, lines: [0] } },

    // ---- NET-SVC-002: IP source routing ------------------------------------
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'default-on', config: DEFAULT_ON, expect: { fail: 1, level: 'warning', absent: true, lines: [0] } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'no ip source-route passes', config: 'hostname R1\nno ip source-route\n', expect: 'pass' },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an explicit ip source-route line is an error at that line', config: 'hostname R1\nip source-route\n', expect: { fail: 1, level: 'error', absent: false, lines: [1] } },
    {
        rule: 'NET-SVC-002',
        vendor: 'cisco',
        name: 'ip options drop drops source-routed packets too',
        config: 'hostname R1\nip options drop\n',
        expect: { pass: true, message: /"ip options drop"/ },
    },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'ip options ignore does not count', config: 'version 15.2\nhostname R1\nip options ignore\n', expect: { fail: 1, level: 'warning', absent: true } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an explicit ip source-route still fails with ip options drop', config: 'hostname R1\nip options drop\nip source-route\n', expect: { fail: 1, level: 'error', absent: false, lines: [2] } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'a fragment is not judged absent', config: 'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n', expect: 'no-failure' },
    // The last ip source-route or no ip source-route line wins, as for NXOS-DATA-001.
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'no ip source-route after ip source-route passes', config: 'version 15.2\nhostname R\nip source-route\nno ip source-route\n', expect: { pass: true, message: /disabled/ } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'ip source-route after no ip source-route is an error at the last line', config: 'version 15.2\nhostname R\nno ip source-route\nip source-route\n', expect: { fail: 1, level: 'error', absent: false, lines: [3], results: 1 } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'two ip source-route lines give one error, at the last', config: 'version 15.2\nhostname R\nip source-route\nip source-route\n', expect: { fail: 1, level: 'error', absent: false, lines: [3], results: 1 } },
    // The missing line is an IOS default: it is reported only with an IOS marker.
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'boot-start-marker is an IOS marker', config: 'hostname R1\nboot-start-marker\nboot-end-marker\n', expect: { fail: 1, level: 'warning', absent: true, lines: [0] } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'service timestamps is an IOS marker', config: 'hostname R1\nservice timestamps log datetime msec\n', expect: { fail: 1, level: 'warning', absent: true, lines: [0] } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'XE 17.9 without a known default asks for verification', config: 'version 17.9\nhostname R1\n', expect: { fail: 1, level: 'info', absent: true, message: /show running-config all/ } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'Catalyst 9300 XE 17.12 defaults off', config: 'version 17.12\nswitch 1 provision c9300-48p\n', expect: { pass: true, message: /disabled by default/ } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'Catalyst 9300 XE 17.18 defaults off', config: 'version 17.18\nswitch 2 provision C9300-24T\n', expect: 'pass' },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'do not infer a 9300 from another model', config: 'version 17.12\nswitch 1 provision c9200-24t\n', expect: { fail: 1, level: 'info', absent: true } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'XE 26.1 model defaults off', config: 'version 26.1\nhostname R1\n', expect: 'pass' },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'XE 26.2 model defaults off', config: 'version 26.2\nhostname R1\n', expect: 'pass' },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'explicit enablement overrides the XE default', config: 'version 26.1\nno ip source-route\nip source-route\n', expect: { fail: 1, level: 'error', lines: [2] } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'a hostname without an IOS marker is not judged absent', config: 'hostname R1\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n', expect: { pass: true, message: /^Not judged for the missing line: no "version", "boot-start-marker" or "service timestamps" line shows a whole Cisco IOS configuration/ } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an ASA export guessed as IOS is not judged absent', config: 'ASA Version 9.8(2)\n!\nhostname asa1\ninterface GigabitEthernet0/0\n nameif outside\n ip address 192.0.2.1 255.255.255.0\n', expect: { pass: true, message: /^Not judged/ } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an IOS XR export guessed as IOS is not judged absent', config: 'hostname xr1\ninterface GigabitEthernet0/0/0/0\n ipv4 address 192.0.2.1 255.255.255.0\n!\nend\n', expect: { pass: true, message: /^Not judged/ } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an NX-OS style version line is not an IOS marker', config: 'version 9.3(8)\nhostname n1\n', expect: { pass: true, message: /^Not judged/ } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an explicit ip source-route is an error without an IOS marker too', config: 'ip source-route\n', expect: { fail: 1, level: 'error', absent: false, lines: [0] } },

    // ---- CISCO-SVC-002: the listed services --------------------------------
    { rule: 'CISCO-SVC-002', vendor: 'cisco', name: 'call-home', config: CALL_HOME, expect: 'no-failure' },
    { rule: 'CISCO-SVC-002', vendor: 'cisco', name: 'defaults', config: SVC_DEFAULTS, expect: 'silent' },
    { rule: 'CISCO-SVC-002', vendor: 'cisco', name: 'boot network is no longer reported', config: 'boot network tftp://192.0.2.1/net.cfg\n', expect: 'no-failure' },
    { rule: 'CISCO-SVC-002', vendor: 'cisco', name: 'service pad still fails', config: 'service pad\n', expect: { fail: 1, level: 'error' } },

    // ---- CISCO-MGMT-008: banner delimiters ---------------------------------
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'glued', config: GLUED, expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a word glued to the closing ^C', config: 'banner login ^CAuthorized use only on this Cisco^C\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a word glued to a one-character delimiter', config: 'banner login #IOS-XE router#\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a multi-line banner', config: 'banner login ^C\nIOS-XE 17.3 router\n^C\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a ^ delimiter before Cisco is not ^C', config: 'banner login ^Cisco router^\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a ^ delimiter: the C belongs to the text', config: 'banner login ^Cwelcome router^\n', expect: 'pass' },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'an unterminated ^C banner on one line', config: 'banner login ^CIOS-XE router\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'an unterminated multi-line ^C banner', config: 'banner login ^CIOS-XE router\nauthorized use only\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a lower-case ^c delimiter', config: 'banner login ^cIOS-XE router^c\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a clean banner passes', config: 'banner login ^CAuthorized access only^C\n', expect: 'pass' },
    { rule: 'CISCO-MGMT-008', vendor: 'cisco', name: 'a word that only contains ios passes', config: 'banner login ^CPrevious sessions are logged^C\n', expect: 'pass' },

    // ---- CISCO-SNMP-003: SNMPv3 security levels ----------------------------
    { rule: 'CISCO-SNMP-003', vendor: 'cisco', name: 'group-only-noauth', config: GROUP_ONLY_NOAUTH, expect: { fail: 1, level: 'warning', message: /NMS/ } },
    { rule: 'CISCO-SNMP-003', vendor: 'cisco', name: 'group-named-priv', config: GROUP_NAMED_PRIV, expect: { fail: 2, level: 'warning', lines: [0, 1] } },
    { rule: 'CISCO-SNMP-003', vendor: 'cisco', name: 'noauth-user', config: NOAUTH_USER, expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-SNMP-003', vendor: 'cisco', name: 'a v3 auth group is a warning', config: 'snmp-server group NMS v3 auth read RO\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-SNMP-003', vendor: 'cisco', name: 'a v3 priv group passes', config: 'snmp-server group NMS v3 priv read RO\n', expect: 'pass' },
    { rule: 'CISCO-SNMP-003', vendor: 'cisco', name: 'a v2c group is not judged', config: 'snmp-server group LEGACY v2c read RO\n', expect: 'no-failure' },
    { rule: 'CISCO-SNMP-003', vendor: 'cisco', name: 'an auth-priv user passes', config: 'snmp-server user alice NMS v3 auth sha example-auth priv aes 256 example-priv\n', expect: 'pass' },
    {
        rule: 'CISCO-SNMP-003',
        vendor: 'cisco',
        name: 'an auth password spelled priv is not the priv keyword',
        config: 'snmp-server user alice NMS v3 auth sha priv\n',
        expect: { fail: 1, level: 'warning' },
    },
    {
        rule: 'CISCO-SNMP-003',
        vendor: 'cisco',
        name: 'a group named v3 is not the version',
        config: 'snmp-server user alice v3 v1\n',
        expect: 'no-failure',
    },
    {
        rule: 'CISCO-SNMP-003',
        vendor: 'cisco',
        name: 'the encrypted keyword and a remote engine are skipped',
        config: 'snmp-server user alice NMS remote 192.0.2.5 udp-port 162 v3 encrypted auth sha example-auth priv aes 128 example-priv\n',
        expect: { pass: true, message: /^SNMPv3 user has auth-priv configured\.$/ },
    },
    {
        rule: 'CISCO-SNMP-003',
        vendor: 'cisco',
        name: 'an auth-only user behind a remote engine with port and VRF fails',
        config: 'snmp-server user alice NMS remote 192.0.2.5 udp-port 162 vrf MGMT v3 auth sha example-auth\n',
        expect: { fail: 1, level: 'warning' },
    },
    {
        rule: 'CISCO-SNMP-003',
        vendor: 'cisco',
        name: 'an auth-only user behind a remote engine without a port fails',
        config: 'snmp-server user alice NMS remote 192.0.2.5 v3 auth sha example-auth\n',
        expect: { fail: 1, level: 'warning' },
    },

    // ---- NET-SNMP-004: the access token ------------------------------------
    { rule: 'NET-SNMP-004', vendor: 'cisco', name: 'rw-prefixed-name', config: RW_PREFIXED_NAME, expect: 'pass' },
    { rule: 'NET-SNMP-004', vendor: 'cisco', name: 'view-rw', config: VIEW_RW, expect: 'pass' },
    { rule: 'NET-SNMP-004', vendor: 'cisco', name: 'lower-case rw', config: 'snmp-server community abc rw\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-SNMP-004', vendor: 'cisco', name: 'tab before RW and an ACL', config: 'snmp-server community abc\tRW 10\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-SNMP-004', vendor: 'cisco', name: 'mixed-case Rw after a view, double spaces', config: 'snmp-server community abc  view  ALL  Rw\n', expect: { fail: 1, level: 'warning' } },
];

defectSuite('Cisco IOS management, secrets and SNMP rules', cases);

// ---- Cisco IOS switching ---------------------------------------------------
// Access mode, PortFast, BPDU guard, the native VLAN and VTP. Each rule has a
// reproduction config; the other cases pin the fixed behaviour,
// including mixed case, double spaces and tabs inside the statements.
// A double space inside the selector's own words
// (`interface`, `vtp`) is an engine selector limit and is not tested here.

const DYNAMIC_DESIRABLE = `interface GigabitEthernet0/1
 switchport access vlan 10
 switchport mode dynamic desirable
`;
const DYNAMIC_AUTO = `interface GigabitEthernet0/1
 switchport access vlan 10
 switchport mode dynamic auto
`;
const FACTORY_DEFAULT_PORT = `interface GigabitEthernet0/1
 description user port
`;
const ACCESS_VLAN1 = `interface GigabitEthernet0/1
 switchport mode access
`;
const GLOBAL_BPDUGUARD = `spanning-tree portfast bpduguard default
interface GigabitEthernet0/1
 switchport mode access
 spanning-tree portfast
`;
const PORTFAST_DISABLE = `interface GigabitEthernet0/1
 switchport mode access
 spanning-tree portfast disable
`;
const BPDUGUARD_DISABLE = `interface GigabitEthernet0/1
 switchport mode access
 spanning-tree portfast
 spanning-tree bpduguard disable
`;
const GLOBAL_PORTFAST_DEFAULT = `spanning-tree portfast default
interface GigabitEthernet0/1
 switchport mode access
`;
const NATIVE_TAG_FIRST = `interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk native vlan tag
 switchport trunk native vlan 1
`;
const V2 = `vtp version 2
`;

const switchingCases: DefectCase[] = [
    // ---- NET-ACCESS-001: a dynamic mode next to an access VLAN --------------
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'dynamic-desirable', config: DYNAMIC_DESIRABLE, expect: { fail: 1, level: 'warning', message: /dynamic desirable/, lines: [0] } },
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'dynamic-auto', config: DYNAMIC_AUTO, expect: { fail: 1, level: 'warning', message: /dynamic auto/, lines: [0] } },
    {
        rule: 'NET-ACCESS-001',
        vendor: 'cisco',
        name: 'mixed case, double spaces and a tab in the dynamic mode line',
        config: 'interface GigabitEthernet0/1\n Switchport  Access Vlan 10\n Switchport  Mode\tDynamic  Auto\n',
        expect: { fail: 1, level: 'warning' },
    },
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'an access VLAN with no mode line still fails', config: 'interface GigabitEthernet0/1\n switchport access vlan 10\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'mode access passes', config: 'interface GigabitEthernet0/1\n switchport access vlan 10\n switchport mode access\n', expect: 'pass' },
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'mode trunk passes', config: 'interface GigabitEthernet0/1\n switchport access vlan 10\n switchport mode trunk\n', expect: 'pass' },
    {
        rule: 'NET-ACCESS-001',
        vendor: 'cisco',
        name: 'an 802.1Q tunnel port (fixed mode, access VLAN as its tunnel VLAN) passes',
        config: 'interface GigabitEthernet0/1\n switchport access vlan 10\n switchport mode dot1q-tunnel\n',
        expect: 'pass',
    },
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'the last mode line counts: access then dynamic auto fails', config: 'interface GigabitEthernet0/1\n switchport access vlan 10\n switchport mode access\n switchport mode dynamic auto\n', expect: { fail: 1, level: 'warning', message: /dynamic auto/ } },
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'the last mode line counts: dynamic auto then access passes', config: 'interface GigabitEthernet0/1\n switchport access vlan 10\n switchport mode dynamic auto\n switchport mode access\n', expect: 'pass' },
    { rule: 'NET-ACCESS-001', vendor: 'cisco', name: 'a dynamic port without an access VLAN is not judged', config: 'interface GigabitEthernet0/1\n switchport mode dynamic desirable\n', expect: { pass: true, message: /No access VLAN/ } },

    // ---- NET-ACCESS-002: judges ports set to access mode ---------------------
    { rule: 'NET-ACCESS-002', vendor: 'cisco', name: 'factory-default-port', config: FACTORY_DEFAULT_PORT, expect: { pass: true, message: /access mode/ } },
    { rule: 'NET-ACCESS-002', vendor: 'cisco', name: 'access-vlan1', config: ACCESS_VLAN1, expect: { fail: 1, level: 'error' } },
    { rule: 'NET-ACCESS-002', vendor: 'cisco', name: 'mixed case and double spaces in the mode line', config: 'interface GigabitEthernet0/1\n Switchport  Mode  ACCESS\n', expect: { fail: 1, level: 'error' } },
    { rule: 'NET-ACCESS-002', vendor: 'cisco', name: 'explicit access VLAN 1 with a tab fails', config: 'interface GigabitEthernet0/1\n switchport mode access\n switchport access\tvlan 1\n', expect: { fail: 1, level: 'error', message: /explicitly uses VLAN 1/ } },
    { rule: 'NET-ACCESS-002', vendor: 'cisco', name: 'the last mode line counts: access then trunk is not judged', config: 'interface GigabitEthernet0/1\n switchport mode access\n switchport mode trunk\n', expect: { pass: true, message: /Not set to access mode/ } },
    { rule: 'NET-ACCESS-002', vendor: 'cisco', name: 'access VLAN 10 passes', config: 'interface GigabitEthernet0/1\n switchport mode access\n switchport access vlan 10\n', expect: 'pass' },

    // ---- NET-ACCESS-004: whole statements and the global defaults -----------
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'global-bpduguard', config: GLOBAL_BPDUGUARD, expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'portfast-disable', config: PORTFAST_DISABLE, expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'bpduguard-disable', config: BPDUGUARD_DISABLE, expect: { fail: 1, level: 'warning', message: /bpduguard disable/ } },
    {
        rule: 'NET-ACCESS-004',
        vendor: 'cisco',
        name: 'bpduguard-disable with the Spanning-Tree  PortFast spelling',
        config: 'interface GigabitEthernet0/1\n switchport mode access\n Spanning-Tree  PortFast\n spanning-tree bpduguard disable\n',
        expect: { fail: 1 },
    },
    {
        rule: 'NET-ACCESS-004',
        vendor: 'cisco',
        name: 'tab-separated BPDUGUARD DISABLE overrides the global default',
        config: 'spanning-tree portfast bpduguard default\ninterface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast\n SPANNING-TREE\tBPDUGUARD\tDISABLE\n',
        expect: { fail: 1, level: 'warning' },
    },
    {
        rule: 'NET-ACCESS-004',
        vendor: 'cisco',
        name: 'BPDU guard enabled in mixed case with double spaces passes',
        config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast\n Spanning-Tree  BpduGuard  Enable\n',
        expect: 'pass',
    },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'PortFast without BPDU guard fails', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast\n', expect: { fail: 1, level: 'warning', lines: [0] } },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'portfast edge without BPDU guard fails', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast edge\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'portfast network is not PortFast', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast network\n', expect: 'no-failure' },
    {
        rule: 'NET-ACCESS-004',
        vendor: 'cisco',
        name: 'an access port gets PortFast from the global default and needs BPDU guard',
        config: GLOBAL_PORTFAST_DEFAULT,
        expect: { fail: 1, level: 'warning', message: /global "spanning-tree portfast default"/ },
    },
    {
        rule: 'NET-ACCESS-004',
        vendor: 'cisco',
        name: 'global PortFast edge default with global edge BPDU guard default passes',
        config: 'spanning-tree portfast edge default\nspanning-tree  portfast  edge  bpduguard  default\ninterface GigabitEthernet0/1\n switchport mode access\n',
        expect: 'pass',
    },
    {
        rule: 'NET-ACCESS-004',
        vendor: 'cisco',
        name: 'the IOS XE global portfast edge default gives an access port PortFast',
        config: 'spanning-tree portfast edge default\ninterface GigabitEthernet0/1\n switchport mode access\n',
        expect: { fail: 1, level: 'warning', message: /global/ },
    },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the last bpduguard line counts: enable then disable fails', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast\n spanning-tree bpduguard enable\n spanning-tree bpduguard disable\n', expect: { fail: 1, level: 'warning', message: /bpduguard disable/ } },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the last bpduguard line counts: disable then enable passes', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast\n spanning-tree bpduguard disable\n spanning-tree bpduguard enable\n', expect: 'pass' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the global default covers a dot1q-tunnel port', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport access vlan 10\n switchport mode dot1q-tunnel\n', expect: { fail: 1, level: 'warning', message: /global/ } },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the global default covers a private-vlan host port', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport private-vlan host-association 100 101\n switchport mode private-vlan host\n', expect: { fail: 1, level: 'warning', message: /global/ } },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the global default with global BPDU guard passes a private-vlan host port', config: 'spanning-tree portfast default\nspanning-tree portfast bpduguard default\ninterface GigabitEthernet0/1\n switchport mode private-vlan host\n', expect: 'pass' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the global default does not cover a private-vlan trunk', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport mode private-vlan trunk secondary\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'plain portfast on a private-vlan trunk does not work', config: 'interface GigabitEthernet0/1\n switchport mode private-vlan trunk secondary\n spanning-tree portfast\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the global default does not cover a dynamic port', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport mode dynamic auto\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the global default does not cover a port with no mode line', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport access vlan 10\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'portfast disable overrides the global default', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast disable\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'the global default does not cover a trunk', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport mode trunk\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'plain portfast on a trunk does not work, so is not judged', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n spanning-tree portfast\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-004', vendor: 'cisco', name: 'portfast trunk on a trunk needs BPDU guard', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n spanning-tree portfast trunk\n', expect: { fail: 1, level: 'warning' } },

    // ---- NET-ACCESS-005 (was JSON-CISCO-002): PortFast on access ports -------
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'portfast-disable', config: PORTFAST_DISABLE, expect: { fail: 1, level: 'info', message: /should have spanning-tree portfast enabled/, lines: [0] } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'global-portfast-default', config: GLOBAL_PORTFAST_DEFAULT, expect: 'no-failure' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'the global default passes with its own message', config: GLOBAL_PORTFAST_DEFAULT, expect: { pass: true, message: /global|Not applicable/ } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'the IOS XE global portfast edge default passes an access port', config: 'spanning-tree portfast edge default\ninterface GigabitEthernet0/1\n switchport mode access\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'portfast disable overrides the global default', config: 'spanning-tree portfast default\ninterface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast disable\n', expect: { fail: 1, level: 'info' } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'portfast network is not PortFast', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast network\n', expect: { fail: 1, level: 'info' } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'an access port with no PortFast line fails', config: 'interface GigabitEthernet0/1\n switchport mode access\n switchport access vlan 10\n', expect: { fail: 1, level: 'info', message: /^Access port interface GigabitEthernet0\/1 should have spanning-tree portfast enabled$/ } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'Spanning-Tree  PortFast in mixed case passes', config: 'interface GigabitEthernet0/1\n switchport mode access\n Spanning-Tree  PortFast\n', expect: 'pass' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'portfast edge with a tab passes', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast\tedge\n', expect: 'pass' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'portfast trunk on an access port passes', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast trunk\n', expect: 'pass' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'portfast edge trunk on an access port passes', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast edge trunk\n', expect: 'pass' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'mode access with double spaces and no PortFast fails', config: 'interface GigabitEthernet0/1\n Switchport  Mode  Access\n', expect: { fail: 1, level: 'info' } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'a shut-down access port is not judged', config: 'interface GigabitEthernet0/1\n switchport mode access\n shutdown\n', expect: { pass: true, message: /Not applicable/ } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'a port-channel in access mode is not judged', config: 'interface Port-channel1\n switchport mode access\n', expect: { pass: true, message: /Not applicable/ } },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'a dynamic port is not an access port', config: 'interface GigabitEthernet0/1\n switchport mode dynamic auto\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'the last mode line counts: access then trunk is not judged', config: 'interface GigabitEthernet0/1\n switchport mode access\n switchport mode trunk\n', expect: 'no-failure' },
    { rule: 'NET-ACCESS-005', vendor: 'cisco', name: 'the last PortFast line counts: portfast then disable fails', config: 'interface GigabitEthernet0/1\n switchport mode access\n spanning-tree portfast\n spanning-tree portfast disable\n', expect: { fail: 1, level: 'info' } },

    // ---- NET-TRUNK-002: the last numeric native VLAN line --------------------
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'native-tag-first', config: NATIVE_TAG_FIRST, expect: { fail: 1, level: 'error', message: /explicitly uses native VLAN 1/ } },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'tag after native VLAN 1 still fails', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n switchport trunk native vlan 1\n switchport trunk native vlan tag\n', expect: { fail: 1, level: 'error' } },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'tag alone leaves native VLAN 1', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n switchport trunk native vlan tag\n', expect: { fail: 1, level: 'error', message: /default native VLAN 1/ } },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'mixed case and double spaces in native VLAN 1', config: 'interface GigabitEthernet0/1\n Switchport  Mode  Trunk\n Switchport  Trunk  Native\tVlan  1\n', expect: { fail: 1, level: 'error' } },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'the last numeric line counts: 999 then 1 fails', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk native vlan 1\n', expect: { fail: 1, level: 'error', message: /explicitly uses native VLAN 1/ } },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'the last numeric line counts: 1 then 999 passes', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n switchport trunk native vlan 1\n switchport trunk native vlan 999\n', expect: 'pass' },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'a tag line between: 999, tag, 1 fails', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n switchport trunk native vlan 999\n switchport trunk native vlan tag\n switchport trunk native vlan 1\n', expect: { fail: 1, level: 'error', message: /explicitly uses native VLAN 1/ } },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'a tag line between: 1, tag, 999 passes', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n switchport trunk native vlan 1\n switchport trunk native vlan tag\n switchport trunk native vlan 999\n', expect: 'pass' },
    { rule: 'NET-TRUNK-002', vendor: 'cisco', name: 'native VLAN 999 with tag passes', config: 'interface GigabitEthernet0/1\n switchport mode trunk\n switchport trunk native vlan tag\n switchport trunk native vlan 999\n', expect: 'pass' },
    { rule: 'NET-TRUNK-002', vendor: 'nxos', name: 'NX-OS native VLAN 1 after tag fails', config: 'interface Ethernet1/1\n  switchport\n  switchport mode trunk\n  switchport trunk native vlan tag\n  switchport trunk native vlan 1\n  no shutdown\n', expect: { fail: 1, level: 'error' } },

    // ---- NET-VLAN-004: versions 1 and 2 outside transparent or off mode ------
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'v2', config: V2, expect: { fail: 1, level: 'warning', message: /version 3 or transparent mode/, lines: [0] } },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'transparent mode with version 2', config: 'vtp mode transparent\nvtp version 2\n', expect: 'no-failure' },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'version 3', config: 'vtp version 3\n', expect: 'pass' },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'version 1 in server mode fails', config: 'vtp mode server\nvtp version 1\n', expect: { fail: 1, level: 'warning', lines: [1] } },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'off mode with version 1 (mode line after the version)', config: 'vtp version 1\nvtp mode off\n', expect: 'no-failure' },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'a device in transparent mode prints version 1', config: 'vtp domain EXAMPLE\nvtp mode transparent\nvtp version 1\n', expect: 'no-failure' },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'mixed case and tabs', config: 'VTP Version\t2\nvtp Mode\tClient\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'TRANSPARENT in capitals with double spaces', config: 'vtp  mode  TRANSPARENT\nvtp version 2\n', expect: 'no-failure' },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'IOS with no mode line still fails version 1', config: 'hostname R1\nvtp domain EXAMPLE\nvtp version 1\n', expect: { fail: 1, level: 'warning', lines: [2] } },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'a feature-specific transparent mode (mst) does not cover VLANs', config: 'vtp mode transparent mst\nvtp version 2\n', expect: { fail: 1, level: 'warning' } },
    // NX-OS default VTP mode: the Nexus 9000 10.5(x) table says transparent; the Nexus 7000 8.x page says
    // transparent in its table and server in its text. With no mode line the rule asks for one, at info.
    { rule: 'NET-VLAN-004', vendor: 'nxos', name: "NX-OS with no mode line (Cisco's own example) is an info finding", config: 'hostname n9k\nfeature vtp\nvtp domain X\nvtp version 2\n', expect: { fail: 1, level: 'info', lines: [3], message: /^VTP version 2 with no vtp mode line on NX-OS: .*default VTP mode.*Set "vtp mode transparent" \(or "vtp mode off"\) explicitly\.$/ } },
    { rule: 'NET-VLAN-004', vendor: 'nxos', name: 'NX-OS with no mode line and version 1 is an info finding', config: 'feature vtp\nvtp version 1\n', expect: { fail: 1, level: 'info', lines: [1], message: /^VTP version 1 with no vtp mode line on NX-OS/ } },
    { rule: 'NET-VLAN-004', vendor: 'nxos', name: 'NX-OS explicit transparent mode passes', config: 'hostname n7k\nfeature vtp\nvtp mode transparent\nvtp version 2\n', expect: { pass: true, message: /with VTP mode transparent|Not a VTP version line/ } },
    { rule: 'NET-VLAN-004', vendor: 'nxos', name: 'NX-OS explicit off mode passes', config: 'hostname n7k\nfeature vtp\nvtp mode off\nvtp version 1\n', expect: { pass: true, message: /with VTP mode off|Not a VTP version line/ } },
    { rule: 'NET-VLAN-004', vendor: 'nxos', name: 'NX-OS version 3 with no mode line passes', config: 'hostname n7k\nfeature vtp\nvtp version 3\n', expect: 'pass' },
    { rule: 'NET-VLAN-004', vendor: 'nxos', name: 'NX-OS vtp mode server with version 2 fails', config: 'hostname n7k\nfeature vtp\nvtp mode server\nvtp version 2\n', expect: { fail: 1, level: 'warning', lines: [3] } },
    { rule: 'NET-VLAN-004', vendor: 'nxos', name: 'NX-OS vtp mode client with version 1 fails', config: 'feature vtp\nvtp mode client\nvtp version 1\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-VLAN-004', vendor: 'cisco', name: 'the last mode line wins', config: 'vtp mode transparent\nvtp mode client\nvtp version 2\n', expect: { fail: 1, level: 'warning' } },
];

defectSuite('Cisco IOS switching rules', switchingCases);

// ---- Cisco IOS routing and interfaces ---------------------------------------
// OSPF interface authentication, HSRP groups, the OSPF router ID, BGP neighbour
// shutdown, OSPF network statements and directed broadcast. Each rule
// has a reproduction config; the other cases pin the fixed behaviour
// around them, including mixed case and tabs inside the statements.

const OSPF_NULL = `interface GigabitEthernet0/0
 ip ospf authentication null
 ip ospf cost 10
`;
const OSPF_PLAINTEXT = `interface GigabitEthernet0/0
 ip ospf authentication
 ip ospf authentication-key 7 0822455D0A16
`;
const OSPF_MDKEY_ONLY = `interface GigabitEthernet0/0
 ip ospf message-digest-key 1 md5 7 0822455D0A16
`;
const OSPF_NETWORK_ONLY = `interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
router ospf 1
 network 192.0.2.0 0.0.0.255 area 0
`;
const HSRP_SECOND_GROUP = `interface Vlan10
 ip address 192.0.2.2 255.255.255.0
 standby 1 ip 192.0.2.1
 standby 1 authentication md5 key-string 7 abc
 standby 2 ip 192.0.2.254
`;
const HSRP_IPV6_GROUP = `interface Vlan10
 standby version 2
 standby 1 ipv6 autoconfig
`;
const HSRP_BARE_IP = `interface Vlan10
 ip address 192.0.2.2 255.255.255.0
 standby 1 ip
`;
const IPV6_ROUTER_OSPF = `ipv6 router ospf 1
 log-adjacency-changes
`;
const VRF_NO_RID = `router ospf 1
  router-id 192.0.2.1
  vrf RED
    area 0 range 198.51.100.0/24
`;
const DESC_SHUTDOWN = `router bgp 65001
 neighbor 192.0.2.1 remote-as 65002
 neighbor 192.0.2.1 description shutdown-test
`;
const OSPF_SECONDARY = `interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip address 198.51.100.1 255.255.255.0 secondary
router ospf 1
 network 198.51.100.0 0.0.0.255 area 0
`;
const DIRECTED_BROADCAST_ACL = `interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip directed-broadcast 110
`;

/** An interface at 192.0.2.1/24 in OSPF process 1 by a network statement, with `lines` added to it and `area` lines to the process. */
const ospfByNetwork = (lines: string, area = ''): string =>
    `interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n${lines}router ospf 1\n network 192.0.2.0 0.0.0.255 area 0\n${area}`;

const routingCases: DefectCase[] = [
    // ---- CISCO-CTRL-002: OSPF interface authentication -----------------------
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'null', config: OSPF_NULL, expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'plaintext', config: OSPF_PLAINTEXT, expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'mdkey-only', config: OSPF_MDKEY_ONLY, expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'network-only', config: OSPF_NETWORK_ONLY, expect: { fail: 1, level: 'warning', message: /GigabitEthernet0\/0/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'message-digest with a key', config: 'interface GigabitEthernet0/0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 7 0822455D0A16\n', expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'message-digest with a key on an interface in an area passes as authenticated', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 example-key\n', expect: { pass: true, message: /authentication is configured/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'null names the setting', config: OSPF_NULL, expect: { fail: 1, level: 'warning', message: /null/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'plaintext names plain text', config: OSPF_PLAINTEXT, expect: { fail: 1, level: 'warning', message: /plain-text/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'message-digest without a key fails', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf authentication message-digest\n', expect: { fail: 1, level: 'warning', message: /no message-digest-key/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'ip ospf area without authentication fails', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n', expect: { fail: 1, level: 'warning', lines: [0] } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'ip ospf cost alone is not an OSPF interface', config: 'interface GigabitEthernet0/1\n ip ospf cost 10\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'ip ospf network alone is not an OSPF interface', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.252\n ip ospf network point-to-point\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'key chain passes', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf authentication key-chain example-chain\n', expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'key-chain without a name fails', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf authentication key-chain\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'area message-digest with the interface key passes', config: ospfByNetwork(' ip ospf message-digest-key 1 md5 example-key\n', ' area 0 authentication message-digest\n'), expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'area message-digest without an interface key fails', config: ospfByNetwork('', ' area 0 authentication message-digest\n'), expect: { fail: 1, level: 'warning', message: /no message-digest-key/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'area plain-text authentication fails', config: ospfByNetwork(' ip ospf authentication-key example\n', ' area 0 authentication\n'), expect: { fail: 1, level: 'warning', message: /plain-text/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'interface null overrides area message-digest', config: ospfByNetwork(' ip ospf authentication null\n ip ospf message-digest-key 1 md5 example-key\n', ' area 0 authentication message-digest\n'), expect: { fail: 1, level: 'warning', message: /null/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'interface plain text overrides area message-digest', config: ospfByNetwork(' ip ospf authentication\n ip ospf message-digest-key 1 md5 example-key\n', ' area 0 authentication message-digest\n'), expect: { fail: 1, level: 'warning', message: /plain-text/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'interface message-digest overrides area plain text', config: ospfByNetwork(' ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 example-key\n', ' area 0 authentication\n'), expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'area 0.0.0.0 in the network statement is area 0', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 1\n network 192.0.2.1 0.0.0.0 area 0.0.0.0\n area 0 authentication message-digest\n', expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'ip ospf area wins over a network statement for the area', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ip ospf 1 area 1\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 1\n network 192.0.2.0 0.0.0.255 area 0\n area 0 authentication message-digest\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'area authentication of another process does not apply', config: 'interface GigabitEthernet0/1\n ip ospf 2 area 0\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 1\n area 0 authentication message-digest\nrouter ospf 2\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a network statement covering only a secondary address does not enable OSPF', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ip address 198.51.100.1 255.255.255.0 secondary\nrouter ospf 1\n network 198.51.100.0 0.0.0.255 area 0\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a network statement that covers no interface judges none', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\nrouter ospf 1\n network 198.51.100.0 0.0.0.255 area 0\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'two covered interfaces, one without authentication', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 example-key\ninterface GigabitEthernet0/2\n ip address 198.51.100.1 255.255.255.0\nrouter ospf 1\n network 192.0.2.0 0.0.255.255 area 0\n network 198.51.100.0 0.0.0.255 area 0\n', expect: { fail: 1, level: 'warning', message: /GigabitEthernet0\/2/, lines: [4] } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a passive interface forms no adjacency', config: ospfByNetwork('', ' passive-interface GigabitEthernet0/1\n'), expect: { pass: true, message: /Passive/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'passive-interface default makes every interface passive', config: ospfByNetwork('', ' passive-interface default\n'), expect: { pass: true, message: /Passive/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'no passive-interface after the default is judged', config: ospfByNetwork('', ' passive-interface default\n no passive-interface GigabitEthernet0/1\n'), expect: { fail: 1, level: 'warning' } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a passive interface of another process is judged', config: 'interface GigabitEthernet0/1\n ip ospf 2 area 0\nrouter ospf 1\n passive-interface GigabitEthernet0/1\nrouter ospf 2\n', expect: { fail: 1, level: 'warning' } },
    // ip unnumbered: the interface borrows the named interface's primary address (fix round 1, I1).
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an unnumbered interface covered by a network statement without authentication fails', config: 'interface Loopback0\n ip address 192.0.2.1 255.255.255.255\ninterface Serial0/0\n ip unnumbered Loopback0\nrouter ospf 1\n network 192.0.2.1 0.0.0.0 area 0\n', expect: { fail: 1, level: 'warning', message: /Serial0\/0/, lines: [2] } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an unnumbered interface with message-digest and a key passes', config: 'interface Loopback0\n ip address 192.0.2.1 255.255.255.255\ninterface Serial0/0\n ip unnumbered Loopback0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 1\n network 192.0.2.1 0.0.0.0 area 0\n', expect: { pass: true, notMessage: /not configured/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an unnumbered interface whose named interface is missing is not judged', config: 'interface Serial0/0\n ip unnumbered Loopback9\nrouter ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an unnumbered interface borrowing from an interface without an address is not judged', config: 'interface Loopback0\n no ip address\ninterface Serial0/0\n ip unnumbered Loopback0\nrouter ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an unnumbered interface takes the area of the borrowed address', config: 'interface Loopback0\n ip address 192.0.2.1 255.255.255.255\ninterface Serial0/0\n ip unnumbered Loopback0\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 1\n network 192.0.2.1 0.0.0.0 area 0\n area 0 authentication message-digest\n', expect: 'pass' },
    // ip ospf shutdown and OSPFv3-only configurations (fix round 1, m1).
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'ip ospf shutdown forms no adjacency', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf shutdown\n', expect: { pass: true, message: /shut down/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'IP OSPF Shutdown in capitals forms no adjacency', config: ospfByNetwork(' IP  OSPF\tShutdown\n'), expect: { pass: true, message: /shut down/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an OSPFv3-only configuration is not a fragment: authentication lines alone are not OSPFv2', config: 'interface GigabitEthernet0/1\n ip ospf authentication null\n ospfv3 1 ipv6 area 0\nrouter ospfv3 1\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an ipv6 router ospf configuration is not a fragment', config: 'interface GigabitEthernet0/1\n ip ospf message-digest-key 1 md5 example-key\n ipv6 ospf 1 area 0\nipv6 router ospf 1\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an OSPFv3 interface (address-family ipv4) passes saying only OSPFv2 is judged', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ospfv3 1 ipv4 area 0\n ospfv3 authentication null\nrouter ospfv3 1\n address-family ipv4 unicast\n  router-id 192.0.2.1\n exit-address-family\n', expect: { pass: true, message: /^OSPF version 2 is not configured on the interface \(OSPFv3 authentication is not judged\)\.$/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'ip ospf area beside an OSPFv3-only process is still judged', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf authentication null\nrouter ospfv3 1\n', expect: { fail: 1, level: 'warning', message: /null/ } },
    // Overlapping network statements: the narrowest covering statement sets the area (fix round 1, m2).
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'overlapping statements, wide first: the host statement sets area 0', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 1\n network 192.0.2.0 0.0.0.255 area 1\n network 192.0.2.1 0.0.0.0 area 0\n area 0 authentication message-digest\n', expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'overlapping statements, narrow first: the host statement sets area 0', config: 'interface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 1\n network 192.0.2.1 0.0.0.0 area 0\n network 192.0.2.0 0.0.0.255 area 1\n area 1 authentication message-digest\n', expect: { fail: 1, level: 'warning' } },
    // The last ip ospf authentication line wins (fix round 1, m5).
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'key-chain then message-digest without a key: the last line wins', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf authentication key-chain example-chain\n ip ospf authentication message-digest\n', expect: { fail: 1, level: 'warning', message: /no message-digest-key/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'message-digest without a key then key-chain: the last line wins', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n ip ospf authentication message-digest\n ip ospf authentication key-chain example-chain\n', expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a loopback in OSPF passes', config: 'interface Loopback0\n ip address 192.0.2.1 255.255.255.255\n ip ospf 1 area 0\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'mixed case and tabs: message-digest with a key passes', config: 'interface GigabitEthernet0/1\n IP OSPF 1 Area 0\n Ip  Ospf  Authentication\tMessage-Digest\n IP OSPF Message-Digest-Key 1 MD5 example-key\n', expect: 'pass' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'mixed case and double spaces: null fails', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n Ip  Ospf  Authentication  NULL\n', expect: { fail: 1, level: 'warning', message: /null/ } },
    // VRFs: a process's network statements reach only interfaces in its own routing table.
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a global process does not cover an interface in a VRF (vrf forwarding)', config: 'hostname R1\nvrf definition CUST\n address-family ipv4\ninterface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 example-key\ninterface GigabitEthernet0/2\n vrf forwarding CUST\n ip address 198.51.100.1 255.255.255.0\nrouter ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n', expect: { pass: true, notMessage: /no authentication/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a global process does not cover an interface in a VRF (ip vrf forwarding)', config: 'hostname R1\nip vrf CUST\ninterface GigabitEthernet0/2\n ip vrf forwarding CUST\n ip address 198.51.100.1 255.255.255.0\nrouter ospf 1\n network 198.51.100.0 0.0.0.255 area 0\n', expect: { pass: true, message: /not configured/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a VRF process covers an interface in the same VRF', config: 'hostname R1\nvrf definition CUST\n address-family ipv4\ninterface GigabitEthernet0/2\n vrf forwarding CUST\n ip address 198.51.100.1 255.255.255.0\nrouter ospf 10 vrf CUST\n network 198.51.100.0 0.0.0.255 area 0\n', expect: { fail: 1, level: 'warning', message: /GigabitEthernet0\/2" has OSPF enabled but no authentication/, lines: [3] } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a VRF process covers an ip vrf forwarding interface of the same VRF', config: 'hostname R1\nip vrf CUST\ninterface GigabitEthernet0/2\n ip vrf forwarding CUST\n ip address 198.51.100.1 255.255.255.0\nrouter ospf 10 vrf CUST\n network 198.51.100.0 0.0.0.255 area 0\n', expect: { fail: 1, level: 'warning', lines: [2] } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a VRF process does not cover a global interface', config: 'hostname R1\ninterface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\nrouter ospf 10 vrf CUST\n network 192.0.2.0 0.0.0.255 area 0\n', expect: { pass: true, message: /not configured/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a VRF process does not cover an interface of another VRF', config: 'hostname R1\ninterface GigabitEthernet0/1\n vrf forwarding OTHER\n ip address 192.0.2.1 255.255.255.0\nrouter ospf 10 vrf CUST\n network 192.0.2.0 0.0.0.255 area 0\n', expect: { pass: true, message: /not configured/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'VRF names are case-sensitive', config: 'hostname R1\ninterface GigabitEthernet0/1\n vrf forwarding cust\n ip address 192.0.2.1 255.255.255.0\nrouter ospf 10 vrf CUST\n network 192.0.2.0 0.0.0.255 area 0\n', expect: { pass: true, message: /not configured/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'two VRFs with the same addresses: each interface takes its own VRF process and area', config: 'hostname R1\ninterface GigabitEthernet0/1\n vrf forwarding A\n ip address 192.0.2.1 255.255.255.0\n ip ospf message-digest-key 1 md5 example-key\ninterface GigabitEthernet0/2\n vrf forwarding B\n ip address 192.0.2.1 255.255.255.0\n ip ospf message-digest-key 1 md5 example-key\nrouter ospf 10 vrf A\n network 192.0.2.0 0.0.0.255 area 0\n area 0 authentication message-digest\nrouter ospf 20 vrf B\n network 192.0.2.0 0.0.0.255 area 0\n', expect: { fail: 1, level: 'warning', message: /GigabitEthernet0\/2" has an OSPF message-digest-key but no message-digest authentication/, lines: [5], results: 2 } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'two VRFs with the same addresses: passive-interface of one process does not cover the other', config: 'hostname R1\ninterface GigabitEthernet0/1\n vrf forwarding A\n ip address 192.0.2.1 255.255.255.0\ninterface GigabitEthernet0/2\n vrf forwarding B\n ip address 192.0.2.1 255.255.255.0\nrouter ospf 10 vrf A\n network 192.0.2.0 0.0.0.255 area 0\n passive-interface GigabitEthernet0/2\nrouter ospf 20 vrf B\n network 192.0.2.0 0.0.0.255 area 0\n passive-interface GigabitEthernet0/1\n', expect: { fail: 2, level: 'warning', lines: [1, 4] } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an unnumbered interface is matched in its own VRF, not the lender\'s', config: 'hostname R1\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\ninterface Serial0/0\n vrf forwarding CUST\n ip unnumbered Loopback0\nrouter ospf 1\n network 192.0.2.1 0.0.0.0 area 0\nrouter ospf 10 vrf CUST\n network 192.0.2.1 0.0.0.0 area 0\n', expect: { fail: 1, level: 'warning', message: /Serial0\/0/, lines: [3] } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'an unnumbered VRF interface is not covered by the global process', config: 'hostname R1\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\ninterface Serial0/0\n vrf forwarding CUST\n ip unnumbered Loopback0\nrouter ospf 1\n network 192.0.2.1 0.0.0.0 area 0\n', expect: 'no-failure' },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'ip ospf area on a VRF interface applies directly', config: 'hostname R1\ninterface GigabitEthernet0/2\n vrf forwarding CUST\n ip address 198.51.100.1 255.255.255.0\n ip ospf 10 area 0\nrouter ospf 10 vrf CUST\n', expect: { fail: 1, level: 'warning', lines: [1] } },
    // An interface that is administratively down forms no adjacency.
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a shut-down interface passes', config: ospfByNetwork(' shutdown\n'), expect: { pass: true, message: /^Shut-down interface forms no OSPF adjacency\.$/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'a shut-down interface with ip ospf area passes', config: 'interface GigabitEthernet0/1\n ip ospf 1 area 0\n shutdown\n', expect: { pass: true, message: /Shut-down/ } },
    { rule: 'CISCO-CTRL-002', vendor: 'cisco', name: 'no shutdown is still judged', config: ospfByNetwork(' no shutdown\n'), expect: { fail: 1, level: 'warning' } },

    // ---- NET-FHRP-002: HSRP authentication per group --------------------------
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'second-group', config: HSRP_SECOND_GROUP, expect: { fail: 1, message: /group 2/ } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'ipv6-group', config: HSRP_IPV6_GROUP, expect: { fail: 1 } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'bare-ip', config: HSRP_BARE_IP, expect: { fail: 1 } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'second-group with a third group: one finding per group at its own line', config: `${HSRP_SECOND_GROUP} standby 3 ip 192.0.2.253\n`, expect: { fail: 2, lines: [4, 5] } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'two groups, each authenticated', config: `${HSRP_SECOND_GROUP} standby 2 authentication md5 key-string example-key\n`, expect: 'pass' },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'a group is found at its first line, not its ip line', config: 'interface Vlan10\n standby 2 priority 110\n standby 2 ip 192.0.2.1\n', expect: { fail: 1, level: 'warning', message: /group 2/, lines: [1] } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'a line without a group number is group 0', config: 'interface Vlan10\n standby ip 192.0.2.1\n', expect: { fail: 1, level: 'warning', message: /group 0/ } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'group 0 with its authentication passes', config: 'interface Vlan10\n standby ip 192.0.2.1\n standby authentication md5 key-string example-key\n', expect: 'pass' },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'group 1 authentication does not cover group 10', config: 'interface Vlan10\n standby 1 ip 192.0.2.1\n standby 1 authentication md5 key-string example-key\n standby 10 ip 192.0.2.10\n', expect: { fail: 1, level: 'warning', message: /group 10/, lines: [3] } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'text authentication is present (CISCO-CTRL-003 judges its type)', config: 'interface Vlan10\n standby 1 ip 192.0.2.1\n standby 1 authentication text example-text\n', expect: 'pass' },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'standby version alone is not a group', config: 'interface Vlan10\n standby version 2\n', expect: { pass: true, message: /No HSRP/ } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'standby version 2 is not group 0: the finding is at the ip line', config: 'interface Vlan10\n standby version 2\n standby ip 192.0.2.1\n', expect: { fail: 1, level: 'warning', message: /group 0/, lines: [2] } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'interface-wide lines are not group 0', config: 'interface Vlan10\n standby use-bia\n standby delay minimum 30\n standby mac-refresh 10\n standby bfd\n standby redirect\n standby ip 192.0.2.1\n', expect: { fail: 1, level: 'warning', message: /group 0/, lines: [6] } },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'a group with no ip or ipv6 line is not active', config: 'interface Vlan10\n standby 1 priority 110\n standby 1 preempt\n', expect: 'no-failure' },
    { rule: 'NET-FHRP-002', vendor: 'cisco', name: 'mixed case and tabs', config: 'interface Vlan10\n Standby  2\tIP 192.0.2.1\n STANDBY 1 IP 192.0.2.2\n Standby 1 Authentication MD5 key-string example-key\n', expect: { fail: 1, level: 'warning', message: /group 2/, lines: [1] } },

    // ---- NET-ROUTE-001: OSPF router ID ----------------------------------------
    { rule: 'NET-ROUTE-001', vendor: 'cisco', name: 'ipv6-router-ospf', config: IPV6_ROUTER_OSPF, expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-ROUTE-001', vendor: 'nxos', name: 'vrf-no-rid', config: VRF_NO_RID, expect: { fail: 1, message: /RED/ } },
    { rule: 'NET-ROUTE-001', vendor: 'nxos', name: 'the VRF finding is at the vrf line', config: VRF_NO_RID, expect: { fail: 1, level: 'warning', lines: [2] } },
    { rule: 'NET-ROUTE-001', vendor: 'cisco', name: 'ipv6 router ospf with a router-id passes', config: 'ipv6 router ospf 1\n router-id 192.0.2.1\n', expect: 'pass' },
    { rule: 'NET-ROUTE-001', vendor: 'nxos', name: 'a VRF with its own router-id passes', config: 'router ospf 1\n  router-id 192.0.2.1\n  vrf EXAMPLE\n    router-id 192.0.2.2\n', expect: 'pass' },
    { rule: 'NET-ROUTE-001', vendor: 'nxos', name: 'process and VRF both without router-id', config: 'router ospf 1\n  log-adjacency-changes\n  vrf EXAMPLE\n    log-adjacency-changes\n', expect: { fail: 2, level: 'warning', lines: [0, 2] } },
    { rule: 'NET-ROUTE-001', vendor: 'nxos', name: "a VRF's router-id does not cover the process", config: 'router ospf 1\n  vrf EXAMPLE\n    router-id 192.0.2.2\n', expect: { fail: 1, level: 'warning', lines: [0] } },
    { rule: 'NET-ROUTE-001', vendor: 'nxos', name: 'the NX-OS interface command ipv6 router ospfv3 is not a process', config: 'feature ospfv3\ninterface Ethernet1/1\n  no switchport\n  ipv6 router ospfv3 1 area 0.0.0.0\n', expect: 'silent' },
    { rule: 'NET-ROUTE-001', vendor: 'cisco', name: 'router ospfv3 without a router-id fails', config: 'router ospfv3 1\n log-adjacency-changes\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-ROUTE-001', vendor: 'cisco', name: 'IOS process in a VRF without a router-id fails', config: 'router ospf 2 vrf EXAMPLE\n network 192.0.2.0 0.0.0.255 area 0\n', expect: { fail: 1, level: 'warning', message: /2 vrf EXAMPLE/ } },

    // ---- NET-ROUTE-005: every BGP neighbour shut down -------------------------
    { rule: 'NET-ROUTE-005', vendor: 'cisco', name: 'desc-shutdown', config: DESC_SHUTDOWN, expect: 'pass' },
    { rule: 'NET-ROUTE-005', vendor: 'cisco', name: 'desc-shutdown with shutdown graceful', config: `${DESC_SHUTDOWN} neighbor 192.0.2.1 shutdown graceful 600\n`, expect: 'pass' },
    { rule: 'NET-ROUTE-005', vendor: 'cisco', name: 'neighbor shutdown fails', config: `${DESC_SHUTDOWN} neighbor 192.0.2.1 shutdown\n`, expect: { fail: 1, level: 'warning', lines: [0] } },
    { rule: 'NET-ROUTE-005', vendor: 'cisco', name: 'mixed case and tabs in neighbor shutdown', config: 'router bgp 65001\n neighbor 192.0.2.1 remote-as 65002\n Neighbor\t192.0.2.1  Shutdown\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-ROUTE-005', vendor: 'cisco', name: 'graceful, then the shutdown written when the timer expires', config: 'router bgp 65001\n neighbor 192.0.2.1 remote-as 65002\n neighbor 192.0.2.1 shutdown graceful 600 community 65001:0\n neighbor 192.0.2.1 shutdown\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-ROUTE-005', vendor: 'cisco', name: 'a shut-down peer group with its own remote-as', config: 'router bgp 65001\n neighbor EXAMPLE peer-group\n neighbor EXAMPLE remote-as 65002\n neighbor EXAMPLE shutdown\n', expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-ROUTE-005', vendor: 'cisco', name: 'one of two neighbours shut down', config: 'router bgp 65001\n neighbor 192.0.2.1 remote-as 65002\n neighbor 192.0.2.1 shutdown\n neighbor 198.51.100.1 remote-as 65003\n', expect: 'pass' },

    // ---- NET-OSPF-001: network statements against primary addresses ----------
    { rule: 'NET-OSPF-001', vendor: 'cisco', name: 'secondary', config: OSPF_SECONDARY, expect: { fail: 1, level: 'warning' } },
    { rule: 'NET-OSPF-001', vendor: 'cisco', name: 'secondary names the secondary address', config: OSPF_SECONDARY, expect: { fail: 1, level: 'warning', message: /secondary/, lines: [4] } },
    { rule: 'NET-OSPF-001', vendor: 'cisco', name: 'a statement covering the primary address passes', config: 'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n ip address 198.51.100.1 255.255.255.0 secondary\nrouter ospf 1\n network 192.0.2.0 0.0.0.255 area 0\n', expect: 'pass' },
    { rule: 'NET-OSPF-001', vendor: 'cisco', name: 'a host statement on a secondary address fails', config: 'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n ip address 198.51.100.1 255.255.255.0 secondary\nrouter ospf 1\n network 198.51.100.1 0.0.0.0 area 0\n', expect: { fail: 1, level: 'warning', message: /secondary/ } },
    { rule: 'NET-OSPF-001', vendor: 'cisco', name: 'a statement covering a primary and a secondary passes', config: 'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n ip address 198.51.100.1 255.255.255.0 secondary\nrouter ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n', expect: 'pass' },
    { rule: 'NET-OSPF-001', vendor: 'cisco', name: 'the last primary ip address replaces an earlier one', config: 'interface GigabitEthernet0/0\n ip address 198.51.100.1 255.255.255.0\n ip address 192.0.2.1 255.255.255.0\nrouter ospf 1\n network 198.51.100.0 0.0.0.255 area 0\n network 192.0.2.0 0.0.0.255 area 0\n', expect: { fail: 1, level: 'warning', lines: [4] } },
    { rule: 'NET-OSPF-001', vendor: 'cisco', name: 'SECONDARY in capitals is a secondary address', config: 'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n IP Address 198.51.100.1 255.255.255.0\tSECONDARY\nrouter ospf 1\n network 198.51.100.0 0.0.0.255 area 0\n', expect: { fail: 1, level: 'warning' } },

    // ---- CISCO-DATA-005: directed broadcast ----------------------------------
    { rule: 'CISCO-DATA-005', vendor: 'cisco', name: 'acl-form', config: DIRECTED_BROADCAST_ACL, expect: { fail: 1, level: 'info', message: /110/ } },
    { rule: 'CISCO-DATA-005', vendor: 'cisco', name: 'the bare form stays an error', config: 'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n ip directed-broadcast\n', expect: { fail: 1, level: 'error' } },
    { rule: 'CISCO-DATA-005', vendor: 'cisco', name: 'mixed case and tabs in the ACL form', config: 'interface GigabitEthernet0/0\n IP  Directed-Broadcast\t110\n', expect: { fail: 1, level: 'info', message: /110/ } },
    { rule: 'CISCO-DATA-005', vendor: 'nxos', name: 'NX-OS ACL name', config: 'interface Vlan10\n  no shutdown\n  ip directed-broadcast EXAMPLE-ACL\n', expect: { fail: 1, level: 'info', message: /EXAMPLE-ACL/ } },
    { rule: 'CISCO-DATA-005', vendor: 'nxos', name: 'NX-OS hw-assist is not an ACL', config: 'interface Vlan10\n  no shutdown\n  ip directed-broadcast hw-assist\n', expect: { fail: 1, level: 'error' } },
    { rule: 'CISCO-DATA-005', vendor: 'cisco', name: 'no ip directed-broadcast passes', config: 'interface GigabitEthernet0/0\n no ip directed-broadcast\n', expect: 'pass' },
];

defectSuite('Cisco IOS routing and interface rules', routingCases);
