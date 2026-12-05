// packages/rules-default/test/defects/cisco-ios.test.ts
// Cisco IOS management, secrets and SNMP rules from the rule defect register:
// enable secret types, local users without a credential, the SSH version,
// IP source routing, the dangerous-services list, login banner delimiters,
// SNMPv3 security levels and read-write communities. The register's
// reproductions are kept verbatim; the other cases pin the fixed behaviour
// around them.

import { defectSuite, type DefectCase } from './cases';

// ---- Register appendix A reproductions (verbatim) ---------------------------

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
const NO_VERSION_LINE = `hostname R1
ip ssh time-out 60
`;
const DEFAULT_ON = `hostname R1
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
        config: 'hostname R1\nline vty 0 4\n transport input  telnet\tSSH\n',
        expect: { fail: 1, level: 'error', absent: true },
    },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input all is SSH in use', config: 'hostname R1\nline vty 0 4\n transport input all\n', expect: { fail: 1, level: 'error', absent: true, lines: [0] } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input all with ip ssh version 2 passes', config: 'hostname R1\nip ssh version 2\nline vty 0 4\n transport input all\n', expect: 'pass' },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input ssh telnet, either order', config: 'hostname R1\nline vty 0 4\n transport input ssh telnet\nline vty 5 15\n transport input telnet ssh\n', expect: { fail: 1, level: 'error', absent: true } },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'transport input none is not SSH in use', config: 'hostname R1\nline vty 0 4\n transport input none\n', expect: 'silent' },
    { rule: 'CISCO-MGMT-004', vendor: 'cisco', name: 'crypto key generate is SSH in use', config: 'hostname R1\ncrypto key generate rsa modulus 2048\n', expect: { fail: 1, level: 'error', absent: true } },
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

    // ---- NET-SVC-002: IP source routing ------------------------------------
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'default-on', config: DEFAULT_ON, expect: { fail: 1, level: 'error', absent: true, lines: [0] } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'no ip source-route passes', config: 'hostname R1\nno ip source-route\n', expect: 'pass' },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an explicit ip source-route line is an error at that line', config: 'hostname R1\nip source-route\n', expect: { fail: 1, level: 'error', absent: false, lines: [1] } },
    {
        rule: 'NET-SVC-002',
        vendor: 'cisco',
        name: 'ip options drop drops source-routed packets too',
        config: 'hostname R1\nip options drop\n',
        expect: { pass: true, message: /"ip options drop"/ },
    },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'ip options ignore does not count', config: 'hostname R1\nip options ignore\n', expect: { fail: 1, level: 'error', absent: true } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'an explicit ip source-route still fails with ip options drop', config: 'hostname R1\nip options drop\nip source-route\n', expect: { fail: 1, level: 'error', absent: false, lines: [2] } },
    { rule: 'NET-SVC-002', vendor: 'cisco', name: 'a fragment is not judged absent', config: 'interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n', expect: 'no-failure' },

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

defectSuite('Cisco IOS management, secrets and SNMP rules (register)', cases);
