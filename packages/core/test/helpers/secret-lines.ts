// packages/core/test/helpers/secret-lines.ts
//
// Configuration lines for property tests of the secret tables: the inputs of
// `secret-mask.test.ts` (keyword lines, untouched lines, blobs, secret words)
// and the vectors of the secret spans brief. Kept apart so that file stays as
// it is.

import type { SecretLineContext } from '../../src';

export interface SecretLine {
  line: string;
  context?: SecretLineContext;
}

const KEYWORD_LINES: readonly string[] = [
  // Cisco IOS / NX-OS / EOS
  'username admin password 0 Hunter2x',
  'username admin privilege 15 secret 9 $9$abcdEFGH$xyz',
  'enable secret level 15 5 $1$abcd$efgh',
  'enable password Hunter2x',
  'tacacs-server key 7 0822455D0A16',
  'radius-server host 10.0.0.5 auth-port 1812 acct-port 1813 key 0 Hunter2x',
  'tacacs-server host 10.1.1.2 key Hunter2x port 49 timeout 5',
  'ip ospf message-digest-key 1 md5 7 Hunter2x',
  'ntp authentication-key 1 md5 Hunter2x 7',
  'neighbor 10.1.1.1 password 0 Hunter2x',
  ' key-string 0 Hunter2x',
  'crypto isakmp key Hunter2x address 10.1.1.1',
  'pre-shared-key address 10.2.2.2 key Hunter2x',
  'snmp-server community S3cretComm RO 99',
  'snmp-server user U G v3 auth sha AuthPw111 priv aes 128 PrivPw222 access NOACL',
  'snmp-server host 10.1.1.1 version 2c S3cretComm',
  'snmp-server host 10.1.1.1 vrf MGMT informs version 2c S3cretComm udp-port 162',
  'snmp-server host 10.1.1.1 S3cretComm',
  'secret 1 0 Hunter2x infinite infinite',
  // Junos, SR OS
  'secret "ab\\" start-time Hunter2x"',
  'secret Hunter1x secret Hunter2x',
  'authentication-key 1 key "Hunter2x" hash2 type message-digest',
  'set system radius-server 10.1.1.2 secret "$9$abcdefgh"',
  'set security ike policy P pre-shared-key ascii-text "$9$abcdefgh"',
  'encrypted-password "$6$abcd$efgh"',
  'set snmp community S3cretComm authorization read-only',
  'community "S3cretComm" r version both',
  // VRP, AOS-Switch, AOS-CX, FortiGate, MikroTik
  'snmp-agent community read cipher %^%#abcdefgh%^%#',
  'snmp-agent target-host trap address udp-domain 10.1.1.1 params securityname S3cretComm v2c',
  'local-user admin password irreversible-cipher $1a$abcdefgh$',
  'authentication-mode md5 1 cipher Hunter2x',
  'peer 10.1.1.1 password simple Hunter2x',
  'password manager user-name "manager" plaintext "Hunter2x"',
  'radius-server host 10.0.0.20 key "Hunter2x" dyn-authorization',
  'snmpv3 user U auth sha auth-pass plaintext Hunter2x priv aes priv-pass plaintext Hunter3x',
  'set psksecret ENC abcdefghijklmnop',
  '/user add name=admin password=Hunter2x group=full',
  'mgmt-user admin root 3d5f6a7b8c9d',
  // SNMPv3 users: Aruba WLC, Cumulus (NVUE, NCLU), EXOS, SR OS classic, VOSS
  'snmp-server user monitor auth-prot sha AuthPw111 priv-prot AES PrivPw222',
  'nv set system snmp-server username monitor auth-sha AuthPw111 encrypt-aes PrivPw222',
  'net add snmp-server username u auth-md5 AuthPw111 encrypt-des PrivPw222',
  'nv set system snmp-server readonly-community-v6 S3cretComm access any',
  'configure snmpv3 add user "monitor" authentication sha AuthPw111 privacy aes 128 PrivPw222',
  'authentication hash md5 AuthPw111 privacy des-key PrivPw222',
  'snmp-server user monitor md5 AuthPw111',
  'snmp-server user mon2 group g sha AuthPw111 aes PrivPw222',
  // A secret that is a skip or storage word of another keyword or vendor
  'snmp-server community read RO',
  'username admin password local role x',
  'tacacs-server host 10.1.1.1 key remote timeout 5',
  'snmp-agent community read cipher Hunter2x',
  'pre-shared-key local Hunter2x',
  // More keywords
  'standby 1 authentication text Hunter2x',
  'standby 1 authentication md5 key-string 7 Hunter2x',
  'vrrp 1 authentication Hunter2x',
  'glbp 1 authentication md5 key-string Hunter2x',
  'vrrp 1 peer authentication text Hunter2x',
  'ip nhrp authentication Hunter2x',
  'key-octet-string Hunter2x',
  'key-hex-string Hunter2x',
  'set-key ascii 0 Hunter2x',
  'copy ftp://user:Hunter2x@10.1.1.1/f flash:',
  'set system login user u authentication plain-text-password-value Hunter2x',
  'wpa-hexkey Hunter2x',
  'wep-key2 Hunter2x',
  'ikepsk Hunter2x',
  'masterip 10.1.1.1 vlan-name V ipsec Hunter2x',
  'string-key Hunter2x',
  'authentication-hex Hunter2x',
  'encryption-hex Hunter2x',
  'security wpa2 psk pass-phrase Hunter2x aes',
  'ascii-key Hunter2x',
  'create account admin ops Hunter2x',
  'create netlogin local-user U Hunter2x',
  'connectivity-association-key Hunter2x',
  'set psk Hunter2x',
  'set auth-pwd Hunter2x',
  'set priv-pwd Hunter2x',
  'set authkey Hunter2x',
  'set enckey Hunter2x',
  'set keypass Hunter2x',
  'set password2 Hunter2x',
  'set authpwd Hunter2x',
  'set privpwd Hunter2x',
  'set authpasswd Hunter2x',
  'set passwd1 Hunter2x',
  'set auth-password-l2 Hunter2x',
  'set secondary-key Hunter2x',
  'ip pim hello-authentication ah-md5 Hunter2x',
  '/ip ipsec peer add address=10.1.1.1 secret=Hunter2x',
  '/interface wireless security-profiles set [ find ] static-key-0=Hunter2x mode=x',
  '/ip ipsec identity add peer=p secrets=Hunter2x',
  '/interface lte apn set pin=1234',
  '<entry name="admin"><phash>Hunter2x</phash></entry>',
];

/** Lines with no secret: no span, and `maskSecretWords` leaves them as they are. */
const UNTOUCHED_LINES: readonly string[] = [
  'interface GigabitEthernet0/1',
  'service password-encryption',
  'key chain KC',
  ' key 1',
  'crypto key generate rsa modulus 2048',
  'route-map RM permit 10',
  ' set community 65000:100 additive',
  'ip community-list standard CL permit 65000:1',
  'isis authentication mode md5 level-1',
  'aaa authentication login default group tacacs+ local',
  'authentication-mode aaa',
  'snmp-server host 10.1.1.1 use-vrf management',
  'snmp-server group G v3 priv',
  'hash sha256',
  'port trunk allow-pass vlan 10 20',
  'password manager',
  'password operator',
  'standby 1 authentication md5 key-chain KC',
  'create account admin ops',
  'set vpn ipsec authentication psk P id x',
];

const OTHER_LINES: readonly string[] = [
  // Blobs anywhere
  'foo $9$abcDEF.ghi bar',
  'x $2y$10$abcdefghijklmnop',
  'cipher text %^%#abc_def%^%# end',
  // Secret words around options
  'snmp-server community public RO 99',
  'secret ZqXV j8KwJ',
  'secret "ZqXV\\" port j8KwJ"',
  // Secret spans brief
  'snmp-server community s3cr3t RO 99',
  'username bob privilege 15 password 0 Hunter2xyz',
  'tacacs-server host 10.1.1.1 key 7 0822455D0A16 timeout 5',
  'snmp-server user u g v3 auth sha AuthPw123 priv aes 128 PrivPw123',
  'pre-shared-key ascii-text "$9$abcDEFghi"; ## SECRET-DATA',
  'add name=pppoe-out1 password=Hunter2xyz user=bob',
  'set password ENC SH2abcdefghijklmnop==',
  'set interfaces ethernet eth0 pppoe 0 password my-wifi-password',
  'enable password two Words',
  'copy ftp://user:Pw9zzz@192.0.2.1/x running-config',
  '<phash>$1$abcdefgh$ijklmnopqrstuv</phash>',
  // Quoted values, settings, PEM armour (an XML element's CDATA section is masked with its wrapper, so it is not here)
  '    authentication-key "$9$abcDEFghiJKL"; ## SECRET-DATA',
  'set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----',
  '/snmp community add name=S3cretComm addresses=10.0.0.0/8',
  '/interface pppoe-client add name=out1 password="two words" user=bob',
  // One-line brace documents, and `##` text that is not the SECRET-DATA marker
  'snmp { community lab-ro { authorization read-only; } }',
  'secret abc }',
  'username bob password 0 Hunter; ## Extra2Zz',
  'pre-shared-key ascii-text "$9$abcDEFghi"; ## secret-data',
];

export const SECRET_LINES: readonly SecretLine[] = [
  ...[...KEYWORD_LINES, ...UNTOUCHED_LINES, ...OTHER_LINES].map((line) => ({ line })),
  // SNMP sections: Huawei `snmp-agent`, FortiGate `config system snmp community`
  { line: 'community read {', context: { snmp: true } },
  { line: ' community read S3cretComm', context: { snmp: true } },
  { line: '        set name "S3cretComm"', context: { snmp: true } },
];
