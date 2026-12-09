/**
 * Planted secrets: generated configurations whose secret values are known, one family per way a secret
 * has been shown or nearly shown on some masking path (mask-paths.ts reads them).
 *
 * Every case is a small configuration of one vendor (`parseAs` is the vendor its text is read as; it
 * differs from `vendor` only in `wrong-schema-key-value`). Its secrets are `Sx` and nine letters and
 * digits, or eleven digits where a form takes a number, from a seeded generator, so a reveal is found by
 * searching the outputs for them; `shown` holds
 * the default community names (`public`, `PRIVATE`) that stay visible wherever a masker shows them.
 * The cases go round robin over the families, and within a family over its shapes, so any count of at
 * least the number of families holds every family. Nothing here reads a real configuration.
 */

export type MaskFamily =
  | 'in-word-quote'
  | 'storage-marker'
  | 'surrogate'
  | 'nested-password'
  | 'snmp-default'
  | 'composed-path'
  | 'xml-short'
  | 'whole-line-then-span'
  | 'echo-after-storage'
  | 'section-lists-children'
  | 'wrong-schema-key-value'
  | 'free-text-secret'
  | 'quote-equals-name'
  | 'banner-trailer'
  | 'blob-into-pattern'
  | 'url-space'
  | 'marker-only'
  | 'keyword-spelled-value'
  | 'algorithm-word'
  | 'type-word-before-key'
  | 'community-forms'
  | 'ipsec-and-net-snmp'
  | 'value-over-lines'
  | 'walk-misread'
  | 'markup-and-policy';

export interface PlantedCase {
  family: MaskFamily;
  vendor: string;
  parseAs: string;
  text: string;
  secrets: readonly string[];
  shown: readonly string[];
  /** `<vendor>#<n>`: the n-th shape of that vendor in the family (from 1), so an exception names the shapes it covers. */
  shape: string;
}

/**
 * One configuration shape: `{S}` and `{S2}` are secrets, `{N}` a name with a quote inside a word. `{t}` and
 * `{t2}` are the nine characters after `Sx` of `{S}` and `{S2}`, in lower case (the secret's own letters
 * are then lower case): a value in one case, which reads as an option word where nothing says it is a
 * value. A shape that uses one also holds the whole secret, where it is masked. `{d}` is a secret of
 * eleven digits, where the form takes a number.
 */
interface Shape {
  vendor: string;
  text: string;
  /** The vendor the text is read as, when it is not `vendor`. */
  parseAs?: string;
}

const shape = (vendor: string, text: string, parseAs?: string): Shape => (parseAs ? { vendor, text, parseAs } : { vendor, text });

/** Names with a quote inside a word (an apostrophe, an inch mark, a `"` after a letter). */
export const QUOTE_NAMES: readonly string[] = ["o'neil", '19"', 'l"admin'];

/** The default community names that stay shown, exactly as written. */
export const DEFAULT_COMMUNITIES: readonly string[] = ['public', 'PRIVATE'];

/** Astral characters: one outside the basic plane of each kind (a letter, a symbol). */
const ASTRAL = ['\u{10000}', '\u{1F511}'];
/** A control character between the two halves of a surrogate pair. */
const SPLIT_PAIR = '\uD83D\u0007\uDE00';
/** Unicode spaces: no-break, em, ideographic, line separator, zero-width no-break. */
const UNICODE_SPACES = ['\u00A0', '\u2003', '\u3000', '\u2028', '\uFEFF'];

const SHAPES: Readonly<Record<MaskFamily, readonly Shape[]>> = {
  // user, SNMP, BGP and IKE lines whose secret came after a name holding a quote inside a word
  'in-word-quote': [
    shape('huawei-vrp', 'aaa\n local-user {N} password simple {S}'),
    shape('huawei-vrp', 'aaa\n local-user {N} password cipher {S}'),
    shape('huawei-vrp', 'snmp-agent usm-user v3 {N} authentication-mode sha {S}'),
    shape('cisco-ios', 'username {N} secret 0 {S}'),
    shape('cisco-ios', 'username {N} privilege 15 password 7 {S}'),
    shape('cisco-ios', 'snmp-server user {N} grp v3 auth sha {S} priv aes 128 {S2}'),
    shape('cisco-nxos', 'username {N} password 0 {S} role network-admin'),
    shape('cisco-nxos', 'snmp-server user {N} network-admin auth sha {S} priv aes-128 {S2}'),
    shape('arista-eos', 'username {N} privilege 15 secret 0 {S}'),
    shape('arista-eos', 'snmp-server user {N} grp v3 auth sha {S} priv aes {S2}'),
    shape('juniper-junos', 'set system login user {N} authentication plain-text-password-value {S}'),
    shape('juniper-junos', 'set snmp v3 usm local-engine user {N} authentication-sha authentication-password {S}'),
    shape('juniper-junos', 'set protocols bgp group {N} authentication-key {S}'),
    shape('paloalto-panos', 'set mgt-config users {N} password {S}'),
    shape('paloalto-panos', 'set network ike gateway {N} authentication pre-shared-key key {S}'),
    shape('vyos', 'set system login user {N} authentication plaintext-password {S}'),
    shape('vyos', 'set vpn ipsec authentication psk {N} secret {S}'),
    shape('mikrotik-routeros', '/user add name={N} password={S} group=full'),
    shape('nokia-sros', '/configure system security user {N} password {S}'),
    shape('cumulus-linux', 'nv set system aaa user {N} password {S}'),
    shape('aruba-aoscx', 'user {N} group administrators password plaintext {S}'),
    shape('aruba-wlc', 'mgmt-user {N} root {S}'),
    shape('aruba-aosswitch', 'snmpv3 user {N} auth sha {S} priv aes {S2}'),
    shape('extreme-exos', 'create account admin {N} {S}'),
    shape('extreme-voss', 'username {N} level rwa password {S}'),
    shape('fortinet-fortigate', 'config user local\n    edit {N}\n        set passwd {S}\n    next\nend'),
    // a later quote that pairs with the in-word quote around the keyword and the secret: only the reading
    // that opens every quote finds the keyword
    shape('cisco-ios', "username a'b 'c password 0 {S}'"),
    shape('cisco-ios', 'username a"b "c secret 0 {S}"'),
    shape('cisco-ios', "snmp-server user a'b 'c grp v3 auth sha {S}'"),
    shape('cisco-nxos', "username a'b 'c password 0 {S}' role network-admin"),
    shape('arista-eos', "username a'b 'c secret 0 {S}'"),
    shape('juniper-junos', "set protocols bgp group a'b 'c authentication-key {S}'"),
    shape('paloalto-panos', "set network ike gateway a'b 'c authentication pre-shared-key key {S}'"),
    shape('huawei-vrp', "aaa\n local-user a'b 'c password simple {S}'"),
    shape('vyos', "set vpn ipsec authentication psk a'b 'c secret {S}'"),
  ],
  // values behind a storage marker or a type word, and the sanitiser's joined range that starts with one
  'storage-marker': [
    shape('cisco-ios', 'username admin password 7 {S}'),
    shape('cisco-ios', 'enable password 7 {S}'),
    shape('cisco-nxos', 'snmp-server user admin network-admin auth md5 0x{S} priv 0x{S2} localizedkey'),
    // a privacy key in one case with no algorithm after an authentication key, also behind `hex`
    shape('cisco-nxos', 'snmp-server user admin network-admin auth md5 {S} priv {t2} localizedkey\nsnmp-server user u2 network-admin auth md5 {S2}'),
    shape('extreme-exos', 'configure snmpv3 add user u1 authentication md5 {S} privacy {t2}\nconfigure snmpv3 add user u2 authentication md5 {S2}'),
    shape('extreme-exos', 'configure snmpv3 add user hex 75:31 authentication md5 hex {t} privacy hex {t2}\nconfigure snmpv3 add user u2 authentication md5 {S} privacy {S2}'),
    // the same after a privacy algorithm and its key size
    shape('extreme-exos', 'configure snmpv3 add user u1 authentication sha {S} privacy aes 128 hex {t2}\nconfigure snmpv3 add user u2 authentication md5 {S2}'),
    shape('cisco-ios', 'snmp-server user u1 g v3 auth sha {S} priv aes 128 hex {t2}\nsnmp-server user u2 g v3 auth sha {S2}'),
    // IOS XR: a password behind a `clear` marker
    shape('cisco-ios', 'snmp-server user u1 g v3 auth md5 clear {t} priv des56 clear {t2}\nsnmp-server user u2 g v3 auth sha {S} priv aes 128 {S2}'),
    shape('fortinet-fortigate', 'config system admin\n    edit "admin"\n        set password ENC {S}\n    next\nend'),
    shape('juniper-junos', 'set system login user u authentication encrypted-password "$9${S}"'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 secret "$9${S}"; ## SECRET-DATA\n    }\n}'),
    shape('juniper-junos', 'set system radius-server 192.0.2.1 secret "$9${S}" ## SECRET-DATA'),
    shape('huawei-vrp', 'aaa\n local-user admin password cipher %^%#{S}'),
    shape('huawei-vrp', 'snmp-agent community read cipher %^%#{S}'),
    shape('paloalto-panos', 'set mgt-config users admin phash -AQ=={S}'),
    shape('mikrotik-routeros', "/user add name=admin comment=SFsfo'neil password={S} x' group=full"),
    shape('arista-eos', 'username admin secret 0x{S}'),
    // a word after a privacy word with no algorithm that starts a value of its own: that value is its own
    shape('cisco-ios', 'snmp-server user u1 g v3 auth md5 {S} priv community {t2}\nsnmp-server user u2 g v3 auth md5 {S2}'),
    shape('extreme-exos', 'configure snmpv3 add user u1 authentication md5 {S} privacy passphrase {t2}\nconfigure snmpv3 add user u2 authentication md5 {S2}'),
    // an EXOS community after its access word
    shape('extreme-exos', 'configure snmp add community readonly {t}\nconfigure snmp add community readwrite encrypted "{S2}"\nconfigure snmp add community readonly {S}'),
    // a keyword after the EXOS access word: its own value
    shape('extreme-exos', 'configure snmp add community readonly password {t}\nconfigure snmp add community readwrite encrypted 7 {t2}\nconfigure snmp add community readonly {S}\nconfigure snmp add community readwrite {S2}'),
  ],
  // astral characters before, inside and after a secret; a control character inside a surrogate pair
  surrogate: [
    shape('cisco-ios', `username ${ASTRAL[0]}admin secret 0 {S}`),
    shape('cisco-ios', `username admin secret 0 ${ASTRAL[1]}{S}`),
    shape('cisco-ios', `username admin secret 0 {S}${ASTRAL[1]}{S2}`),
    shape('cisco-ios', `snmp-server community {S}${ASTRAL[0]} RO`),
    shape('cisco-ios', `snmp-server community {S}${SPLIT_PAIR}{S2} RO`),
    shape('cisco-ios', `username x${ASTRAL[0]}"a b" password 0 {S}`),
    shape('cisco-ios', `username x\uD801\u0007\uDC00"a b" password 0 {S}`),
    shape('juniper-junos', `set system login user ${ASTRAL[0]} authentication plain-text-password-value {S}`),
    shape('huawei-vrp', `aaa\n local-user a${ASTRAL[1]}b password simple {S}${ASTRAL[0]}`),
    shape('mikrotik-routeros', `/user add name=a${SPLIT_PAIR} password={S}${ASTRAL[1]}{S2} group=full`),
  ],
  // passwords whose secret depends on their section (a default community below a bare secret keyword is a secret too)
  'nested-password': [
    shape('cisco-ios', 'line vty 0 4\n password {S}\n login'),
    shape('cisco-ios', 'line con 0\n password 7 {S}'),
    shape('cisco-nxos', 'line vty\npassword {S}'),
    shape('nokia-sros', 'configure {\n    router "Base" {\n        bgp {\n            authentication-key "{S}" { {S2}"\n        }\n    }\n}'),
    shape('nokia-sros', 'configure {\n    system {\n        security {\n            secret "a" { {S}"\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                {S};\n            }\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    root-authentication {\n        encrypted-password {\n            {S};\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                public {S};\n            }\n        }\n    }\n}'),
    // lines whose secret only their section shows, and on which a quote makes a later word read as a
    // value: the closing tag after `PassWord`, the `ascii` before a quote that is never closed
    shape('juniper-junos', 'system {\n    root-authentication {\n        encrypted-password {\n            "{S}"Ef34 " wpa-psk " PassWord</entry> authentication-key\n        }\n    }\n}'),
    shape('cisco-ios', 'snmp-server group g v3 priv\n 5 community=name= {S} key ascii " '),
    // a quoted string glued to more text by `;`: one reading closes it there, another reads on
    shape('cisco-ios', 'snmp-server group g v3 priv\n 5 community=name= {S} "Sx1 key";<b>Gh56Jk</b>'),
    shape('cisco-ios', 'snmp-server group g v3 priv\n 5 community=name= {S} " wpa-psk ";, <x>Gh56Jk</x>'),
    shape('cisco-ios', 'snmp-server group g v3 priv\n 5 community=name= {S} "Sx1 key";xascii'),
    // the same string glued to the next text by a Unicode space, which separates no words
    ...UNICODE_SPACES.map((space) => shape('cisco-ios', `snmp-server group g v3 priv\n 5 community=name= {S} "Sx1 key";${space}<b>Gh56Jk</b>`)),
    // a value below a bare secret keyword on a line that holds another statement: inline braces, the
    // section closed on the same line, lines joined by lone carriage returns
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                {S} { password {S2}; }\n            }\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                public {S}; } port 1812;\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                {S};\r            }\r            port 1812;\n        }\n    }\n}'),
  ],
  // default communities beside look-alikes: the defaults stay shown, the look-alikes are secrets
  // (a default below a bare secret keyword is in `nested-password`)
  'snmp-default': [
    shape('cisco-ios', 'snmp-server community public RO\nsnmp-server community private-{S} RW\nsnmp-server community PRIVATE RO\nsnmp-server community public{S2} RO'),
    shape('cisco-nxos', 'snmp-server community public group network-operator\nsnmp-server community private{S} group network-admin'),
    shape('arista-eos', 'snmp-server community public ro\nsnmp-server community PRIVATE{S} rw'),
    shape('juniper-junos', 'snmp {\n    community public {\n        authorization read-only;\n    }\n    community public-{S} {\n        authorization read-write;\n    }\n}'),
    shape('juniper-junos', 'set snmp community public authorization read-only\nset snmp community private{S} authorization read-write'),
    shape('huawei-vrp', 'snmp-agent community read public\nsnmp-agent community write private-{S}'),
    shape('mikrotik-routeros', '/snmp community add name=public\n/snmp community add name=private{S}'),
    shape('vyos', 'set service snmp community public authorization ro\nset service snmp community public{S} authorization rw'),
    shape('aruba-aosswitch', 'snmp-server community "public" unrestricted\nsnmp-server community "private-{S}" operator'),
    shape('aruba-aoscx', 'snmp-server community public\nsnmp-server community PRIVATE-{S}'),
    shape('cumulus-linux', 'trapsess -v 2c -c public 192.0.2.2\ntrapsess -v 2c -c public{S} 192.0.2.3'),
  ],
  // a finding's path composed from ancestor or neighbour statements (secret-storage rules)
  'composed-path': [
    shape('juniper-junos', 'snmp {\n    community {S} {\n        authentication-key {S2};\n    }\n}'),
    shape('juniper-junos', 'set snmp community {S} authentication-key {S2}'),
    shape('juniper-junos', 'snmp {\n    community public {\n        authentication-key {S};\n    }\n}'),
    shape('nokia-sros', 'configure\n    system\n        security\n            snmp\n                community {S} r version both\n                    authentication-key {S2}\n            exit\n        exit\n    exit\nexit'),
    shape('nokia-sros', 'configure {\n    system {\n        security {\n            snmp {\n                community {S} {\n                    secret {S2}\n                }\n            }\n        }\n    }\n}'),
    shape('aruba-aosswitch', 'snmp-server community {S} operator\npassword manager user-name "manager" plaintext {S2}'),
    shape('aruba-aosswitch', 'snmp-server community {S}\nradius-server key {S2}'),
  ],
  // PAN-OS XML secret elements, one after a `/key` piece
  'xml-short': [
    shape('paloalto-panos', '<config>\n  <mgt-config>\n    <users>\n      <entry name="admin">\n        <phash>{S}</phash>\n      </entry>\n    </users>\n  </mgt-config>\n</config>'),
    shape('paloalto-panos', '<entry name="k/key"><key>{S}</key></entry>'),
    shape('paloalto-panos', '<config><devices><entry name="d"><key>{S}</key><password>{S2}</password></entry></devices></config>'),
    shape('paloalto-panos', '<entry name="g"><authentication><pre-shared-key><key>{S}</key></pre-shared-key></authentication></entry>'),
  ],
  // a `key=value` secret on a line where another span follows (the sanitiser's whole-line branch)
  'whole-line-then-span': [
    shape('mikrotik-routeros', '/ppp secret add name=u password={S} remote-address=192.0.2.9 profile=p secret {S2}'),
    shape('mikrotik-routeros', '/user add name=u password={S} group=full secret={S2}'),
    shape('cisco-ios', 'archive\n path ftp://admin:{S}@192.0.2.1/cfg password {S2}'),
    shape('vyos', 'set system login user u authentication plaintext-password={S} encrypted-password {S2}'),
  ],
  // a lone value after a storage word, as an echo rule prints it
  'echo-after-storage': [
    shape('cisco-ios', 'key chain K\n key 1\n  key-string 7 {S}'),
    shape('cisco-ios', 'interface Gi1\n ip ospf authentication-key 7 {S}'),
    shape('fortinet-fortigate', 'config system admin\n    edit "admin"\n        set password ENC {S}\n    next\nend'),
    shape('fortinet-fortigate', 'config user local\n    edit "u"\n        set passwd ENC {S}\n    next\nend'),
    shape('cisco-ios', 'line vty 0 4\n password 7 {S}'),
  ],
  // a section whose message lists its children's ids
  'section-lists-children': [
    shape('cisco-ios', 'line vty 0 4\n password {S}\n transport input ssh'),
    shape('cisco-ios', 'router bgp 65000\n neighbor 192.0.2.1 password {S}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 secret {S};\n    }\n}'),
    shape('huawei-vrp', 'aaa\n local-user admin password simple {S}'),
    shape('arista-eos', 'router bgp 65000\n   neighbor 192.0.2.1 password 0 {S}'),
    // a child's id inside a sibling's id: the longer one is masked whole
    shape('cisco-ios', 'line vty 0 4\n password Ab\n password Ab{S}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 secret Ab;\n        192.0.2.1 secret Ab{S};\n    }\n}'),
    shape('cisco-ios', 'enable secret 0 Ab1\nenable secret 0 Ab1{S}'),
  ],
  // text of one platform read under another's schema: the schema-free forms still mask
  'wrong-schema-key-value': [
    shape('mikrotik-routeros', '/user add name=admin password={S} group=full', 'juniper-junos'),
    shape('mikrotik-routeros', `/user add name=admin password={S}"'x group=full`, 'juniper-junos'),
    shape('mikrotik-routeros', '/ppp secret add name=u password={S}', 'cisco-ios'),
    shape('juniper-junos', 'set system login user u authentication plain-text-password-value {S}', 'vyos'),
    shape('vyos', 'set system login user u authentication plaintext-password {S}', 'juniper-junos'),
    shape('mikrotik-routeros', '/tool e-mail set password={S} user=u', 'huawei-vrp'),
  ],
  // a secret-looking line inside a banner or a message
  'free-text-secret': [
    shape('cisco-ios', 'banner motd ^C\n enable password {S}\n^C'),
    shape('cisco-ios', 'banner login ^C\nusername admin password 0 {S}\n^C\nhostname r1'),
    shape('cisco-nxos', 'banner motd #\npassword {S}\n#'),
    shape('arista-eos', 'banner login\nsecret {S}\nEOF'),
  ],
  // a user name holding quotes and `=` before the password
  'quote-equals-name': [
    shape('cisco-ios', 'username a"b="c " password 0 {S}'),
    shape('cisco-ios', 'username a"b="c " secret 0 {S}'),
    shape('cisco-ios', 'username a"b="c " privilege 15 password 7 {S}'),
    shape('cisco-ios', "username x'y='z ' password 0 {S}"),
    shape('cisco-ios', 'snmp-server user a"b="c " grp v3 auth sha {S}'),
    shape('cisco-nxos', 'username a"b="c " password 0 {S} role network-admin'),
    shape('arista-eos', 'username a"b="c " secret 0 {S}'),
    shape('huawei-vrp', 'aaa\n local-user a"b="c " password simple {S}'),
  ],
  // statements after a banner's closing delimiter on the same line, also after a one-character delimiter
  'banner-trailer': [
    shape('cisco-ios', 'banner motd ^C\nWelcome\n^C enable secret {S}'),
    shape('cisco-ios', 'banner login #\nhello\n# username admin password 0 {S}'),
    shape('cisco-nxos', 'banner motd #\nhello\n# password {S}'),
    shape('cisco-ios', 'banner motd ^C hello ^C username admin password 0 {S}'),
    shape('arista-eos', 'banner login\nhello\nEOF username admin secret 0 {S}'),
    shape('cisco-ios', 'banner motd c Sec enable secret 0 {S}'),
  ],
  // a blob that runs on into a URL password or an XML secret element
  'blob-into-pattern': [
    shape('cisco-ios', 'interface Gi1\n description $1${S}$ab-x://u:{S2}@h y'),
    shape('cisco-ios', 'archive\n path $9${S}-ftp://u:{S2}@192.0.2.1/cfg'),
    shape('juniper-junos', 'set system login message "$9${S}-ftp://u:{S2}@h/x"'),
    shape('paloalto-panos', '<entry name="u"><description>$1${S}$ab</description><phash>{S2}</phash></entry>'),
    shape('paloalto-panos', '<config><x>$9${S}<phash>{S2}</phash></x></config>'),
    // the URL password holds a space or a quote: the blob runs on over the password and the host
    shape('cisco-ios', 'interface Gi1\n description $9${S}-ftp://u:a b@{S2}.example/x'),
    shape('cisco-ios', 'interface Gi1\n description $1$ab${S}-http://a:b"Q@{S2}/'),
    // a blob that runs on over the storage word of the next blob, which runs on over that of a third
    shape('cisco-ios', 'interface Gi1\n description %^%#abcdEF%^%#ENC {S}AAAAAA==ENC {S2}AAAAAA=='),
  ],
  // a URL password that holds whitespace, after an option that takes an argument
  'url-space': [
    shape('cisco-ios', 'encrypted-password user-name http://a:{S} {S2}@d/x'),
    shape('cisco-ios', 'snmp-server community http://a:{S} {S2}@d/x rw'),
    shape('juniper-junos', 'set system login user u authentication encrypted-password user-name http://a:{S} {S2}@d/x'),
  ],
  // a Junos secret marker behind a keyword with no value word: the marker's word is masked as the value's
  'marker-only': [
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret ; ## SECRET-DATA\n            port 1812;\n        }\n        192.0.2.2 secret {S};\n    }\n}'),
    shape('juniper-junos', 'set system radius-server 192.0.2.1 secret ; ## SECRET-DATA\nset system radius-server 192.0.2.2 secret {S}'),
  ],
  // a secret spelled like a keyword (`-auth-key`, `-Secret`, `-password`) where a value starts: before more
  // words it was passed over as a chained keyword and the next word taken for the value; at the end of a
  // line the word projection showed it. IOS XR and ASA lines are read as IOS.
  'keyword-spelled-value': [
    shape('cisco-ios', 'snmp-server user u1 g1 v3 auth md5 {S}-auth-key priv {S2}-priv-key'),
    shape('cisco-ios', 'snmp-server user u1 g1 v3 auth md5 {S}-auth-key priv des {S2}-priv-key'),
    shape('cisco-ios', 'snmp-server user u1 g1 v3 auth md5 {S}-auth-key priv aes 128 {S2}-priv-key'),
    shape('cisco-ios', 'snmp-server user u1 g1 v3 auth sha {S}-Secret priv aes 256 {S2}-Secret access 99'),
    shape('cisco-ios', 'snmp-server user u1 g1 v3 auth sha256 {S}-auth-key priv aes 256 {S2}-priv-key'),
    shape('cisco-ios', 'snmp-server user u1 g1 v3 auth md5 clear {S}-auth-key priv des56 clear {S2}-priv-key'),
    shape('cisco-ios', 'username admin privilege 15 password 0 {S}-Secret'),
    shape('cisco-ios', 'ntp authentication-key 1 md5 {S}-md5-key 7'),
    shape('cisco-ios', 'crypto isakmp key {S}-secret address 192.0.2.1'),
    shape('cisco-ios', 'interface Gi1\n isis password {S}-password level-1'),
    shape('cisco-nxos', 'snmp-server user u1 network-admin auth md5 {S}-auth-key priv {S2}-priv-key'),
    shape('cisco-nxos', 'snmp-server user u1 network-admin auth sha {S}-auth-key priv aes-128 {S2}-priv-key'),
    shape('cisco-nxos', 'username admin password 0 {S}-Secret role network-admin'),
    shape('cisco-nxos', 'radius-server host 192.0.2.1 key 0 {S}-secret authentication accounting'),
    shape('cisco-nxos', 'tacacs-server host 192.0.2.1 key 0 {S}-secret port 49'),
    shape('arista-eos', 'snmp-server user u1 g1 v3 auth sha512 {S}-auth-key priv aes256 {S2}-priv-key'),
    shape('arista-eos', 'username admin privilege 15 role network-admin secret 0 {S}-Secret'),
    shape('extreme-exos', 'configure snmpv3 add user u1 authentication md5 {S}-auth-key privacy {S2}-priv-key'),
    shape('extreme-exos', 'configure snmpv3 add user u1 authentication sha {S}-auth-key privacy aes 128 {S2}-priv-key'),
    shape('extreme-exos', 'configure snmpv3 add user u1 authentication md5 {S} privacy {S2}-priv-key volatile'),
    shape('extreme-voss', 'snmp-server user u1 md5 {S}-auth-key des {S2}-priv-key'),
    shape('huawei-vrp', 'snmp-agent usm-user v3 u1 authentication-mode md5 {S}-auth-key privacy-mode des56 {S2}-priv-key'),
    shape('huawei-vrp', 'snmp-agent usm-user v3 u1 authentication-mode sha cipher {S}-auth-key privacy-mode aes128 cipher {S2}-priv-key'),
    shape('huawei-vrp', 'aaa\n local-user admin password irreversible-cipher {S}-Secret'),
    shape('aruba-aosswitch', 'snmpv3 user u1 auth md5 {S}-auth-key priv des {S2}-priv-key'),
    shape('aruba-aoscx', 'snmpv3 user u1 auth sha auth-pass plaintext {S}-auth-key priv aes priv-pass plaintext {S2}-priv-key'),
    shape('aruba-aoscx', 'radius-server host 192.0.2.1 key plaintext {S}-secret vrf mgmt'),
    shape('juniper-junos', 'set snmp v3 usm local-engine user u1 authentication-md5 authentication-password {S}-auth-key'),
    shape('juniper-junos', 'set protocols isis level 2 authentication-key {S}-secret authentication-type md5'),
    shape('juniper-junos', 'protocols {\n    bgp {\n        group G {\n            authentication-key "{S}-auth-key"; ## SECRET-DATA\n        }\n    }\n}'),
    shape('nokia-sros', 'configure system security user "u1" snmp authentication hash md5 {S}-auth-key privacy des-key {S2}-priv-key'),
    shape('nokia-sros', 'configure router ospf area 0 interface "i" authentication-key {S}-auth-key hash2'),
    shape('cumulus-linux', 'nv set service snmp-server username u1 auth-md5 {S}-auth-key encrypt-des {S2}-priv-key'),
    shape('paloalto-panos', 'set deviceconfig system snmp-setting access-setting version v3 users u1 authpwd {S}-auth-key privpwd {S2}-priv-key'),
    shape('vyos', 'set interfaces ethernet eth0 vif 2 pppoe 0 password {S}-secret'),
    shape('fortinet-fortigate', 'config system snmp user\n    edit "u1"\n        set auth-pwd {S}-auth-key\n        set priv-pwd {S2}-priv-key\n    next\nend'),
    shape('mikrotik-routeros', '/snmp community add name=c1 authentication-password={S}-auth-key encryption-password={S2}-priv-key'),
  ],
  // an algorithm spelled as the lists do not name it, a marker or a key number before a key, and Net-SNMP
  // `createUser` lines (no keyword at all): the key was not found, or was taken for a word after the value
  // (shown where it reads as an option word)
  'algorithm-word': [
    shape('cisco-nxos', 'snmp-server user u1 network-admin auth sha-384 {S} priv aes-128 {S2}'),
    shape('cisco-nxos', 'snmp-server user u1 network-admin auth sha-224 {S} priv {S2} localizedkey'),
    shape('huawei-vrp', 'snmp-agent usm-user v3 u1 authentication-mode sha2-224 {t} privacy-mode 3des168 {t2}\nsnmp-agent usm-user v3 u2 authentication-mode sha {S} privacy-mode aes128 {S2}'),
    shape('huawei-vrp', 'snmp-agent usm-user v3 u1 authentication-mode sha2-224 cipher {t}\nsnmp-agent usm-user v3 u2 authentication-mode sha cipher {S}'),
    shape('cisco-ios', 'ntp authentication-key 1 md5 clear {t}\nntp authentication-key 2 md5 encrypted {S}'),
    shape('cisco-ios', 'key chain K1\n key 1\n  key-string clear {t}\n key 2\n  key-string 0 {S}'),
    shape('extreme-voss', 'snmp-server user u1 sha256 {S} aes256 {S2}'),
    shape('extreme-exos', 'configure ospf vlan v1 authentication encrypted md5 1 {t}\nconfigure ospf vlan v2 authentication md5 1 {S}'),
    shape('cumulus-linux', 'createUser u1 SHA {S} AES {S2}'),
    shape('cumulus-linux', 'createUser u2 MD5 {S} DES {S2}'),
    shape('cumulus-linux', 'createUser -e 0x8000000001020304 u3 SHA-512 {S} AES-256 {S2}'),
    shape('cumulus-linux', 'createUser u4 SHA-224 {t} AES-128 {t2}\ncreateUser u5 SHA-384 {S} AES-192 {S2}'),
  ],
  // a key after a type, key-id or marker word, and a key spelled like that word; a number after a type number
  'type-word-before-key': [
    shape('cisco-ios', 'router isis 1\n lsp-password text clear {t}\nrouter isis 2\n lsp-password text clear {S}'),
    shape('cisco-ios', 'router isis 1\n interface Gi0/0/0/0\n  hello-password text clear {t}\n  hello-password text clear {S}'),
    shape('cisco-ios', 'key config-key password-encrypt {t}\nkey config-key password-encrypt {S}'),
    shape('cisco-ios', 'snmp-server community encrypted {t} RO\nsnmp-server community encrypted {S} RW'),
    shape('huawei-vrp', 'isis 1\n area-authentication-mode hmac-sha256 key-id 1 plain {t}\n domain-authentication-mode hmac-sha256 key-id 2 cipher {S}'),
    shape('huawei-vrp', 'interface GigabitEthernet0/0/1\n isis authentication-mode hmac-sha256 key-id 3 plain {t}\n rip authentication-mode md5 usual plain {S}'),
    shape('huawei-vrp', 'interface GigabitEthernet0/0/2\n rip authentication-mode md5 nonstandard plain {t} 1\n rip authentication-mode md5 rfc2453 cipher {S}'),
    shape('cisco-nxos', 'feature bgp\nrouter bgp 64500\n  neighbor 192.0.2.2\n    password 3 {d} cipher {S}'),
  ],
  // SNMP communities after an index, and IKE keys named by `ike-key`
  'community-forms': [
    shape('juniper-junos', 'set snmp v3 snmp-community idx1 community-name {t}\nset snmp v3 snmp-community idx2 community-name {S}'),
    shape('juniper-junos', 'snmp {\n    v3 {\n        snmp-community idx1 {\n            community-name "{S}";\n        }\n    }\n}'),
    shape('juniper-junos', 'security {\n    ike {\n        ike-key {S} {\n            pre-shared-key ascii-text {S2};\n        }\n    }\n}'),
    shape('nokia-sros', 'configure\n    ipsec\n        ike-key {S}\n            pre-shared-key "{S2}"\n        exit\n    exit\nexit'),
    // an index, then a community in one case or with a hex marker; a community after `encrypted`
    shape('extreme-exos', 'configure snmpv3 add community 1 name {t} user u1\nconfigure snmpv3 add community 2 name {S} user u2'),
    shape('extreme-exos', 'configure snmpv3 add community 3 name hex {t} user u1\nconfigure snmpv3 add community 4 name {S}-secret user u2'),
    shape('cisco-ios', 'snmp-server community encrypted {S}-secret RO\nsnmp-server community encrypted example-snmp-{t} RW'),
  ],
  // OSPFv3 IPsec keys after their algorithm, and Net-SNMP users, communities and passphrases
  'ipsec-and-net-snmp': [
    shape('cisco-ios', 'interface Gi1\n ipv6 ospf authentication ipsec spi 500 sha1 {t}\ninterface Gi2\n ipv6 ospf authentication ipsec spi 501 sha1 {S}'),
    shape('cisco-ios', 'interface Gi1\n ospfv3 authentication ipsec spi 502 sha1 {t}\n ospfv3 1 authentication ipsec spi 503 sha1 {S}'),
    shape('cisco-ios', 'ipv6 router ospf 1\n area 0 authentication ipsec spi 504 sha1 {t}\n area 1 authentication ipsec spi 505 sha1 {S}'),
    shape('cisco-ios', 'interface Gi1\n ipv6 ospf encryption ipsec spi 506 esp aes-cbc 128 {t} sha1 {S}'),
    shape('cisco-ios', 'interface Gi1\n ospfv3 encryption ipsec spi 507 esp null sha1 {t}\n ospfv3 encryption ipsec spi 508 esp 3des {S} md5 {S2}'),
    shape('cisco-nxos', 'interface Ethernet1/1\n  ospfv3 authentication ipsec spi 509 sha1 {t}\n  ospfv3 authentication ipsec spi 510 sha1 {S}'),
    shape('cumulus-linux', 'createUser u1 SHA {S2} AES-256-C {t}\ncreateUser u2 SHA {S2} AES-192-C {S}'),
    shape('cumulus-linux', 'createUser u3 SHA-256 {S2} AES256C {t}\ncreateUser u4 MD5 {S2} AES192C {S}'),
    shape('cumulus-linux', 'trapsess -v 3 -u u1 -a SHA -A {S} -x AES -X {S2} -l authPriv 192.0.2.1\ntrapsess -v 2c -c {S2} 192.0.2.2'),
    shape('cumulus-linux', 'defAuthPassphrase {S}\ndefPrivPassphrase {S2}\ndefPassphrase {S}'),
    shape('cumulus-linux', 'rocommunity {S} 192.0.2.0/24\nrwcommunity {S2} default\nrocommunity6 {S} 2001:db8::/32\ntrapcommunity {S2}'),
    shape('cumulus-linux', 'com2sec local default {S}\ncom2sec -Cn ctx1 mynet 192.0.2.0/24 {S2}'),
    shape('cumulus-linux', 'com2sec6 local default {S}'),
  ],
  // a secret value that runs on over lines: a quote open over a line end, a `\` at the end of a line, XML
  // element text on lines of its own
  'value-over-lines': [
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret "{S2}\n{S}"; port 1812;\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            secret "{S2}\n<b>x</b>"; secret "{S}";\n        }\n    }\n}'),
    shape('nokia-sros', 'configure\n    system\n        security\n            snmp\n                community "{S2}\n{S}" r version both\n            exit\n        exit\n    exit\nexit'),
    shape('mikrotik-routeros', '/user add name=u password={S2}\\\n    {S} group=full'),
    shape('mikrotik-routeros', '/user add name=u password={S2}\\\r\n    {S} group=full'),
    shape('paloalto-panos', '<config>\n  <mgt-config>\n    <users>\n      <entry name="admin">\n        <phash>\n{S}\n        </phash>\n      </entry>\n    </users>\n  </mgt-config>\n</config>'),
    shape('paloalto-panos', '<entry name="g"><authentication><pre-shared-key><key>\n{S}\n</key></pre-shared-key></authentication></entry>'),
  ],
  // statements the secret walk misreads: a Junos community with a key below it, a bare secret keyword
  // after an annotation, and one inside a deactivated block
  'walk-misread': [
    shape('juniper-junos', 'community {S} {\n    authentication-key {S2};\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            inactive: secret {\n                {S};\n            }\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            replace: secret {\n                {S};\n            }\n        }\n    }\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            protect: secret {\n                {S};\n            }\n        }\n    }\n}'),
    // the active `version` statement gives every path an output
    shape('juniper-junos', 'version 1.0;\ninactive: system {\n    radius-server {\n        192.0.2.1 {\n            secret {\n                {S};\n            }\n        }\n    }\n}'),
    // a community with a key below it in routing policy, a deactivated community inside `snmp`, a deactivated
    // value quoted over lines, an annotated community, and a quoted community outside `snmp`
    shape('juniper-junos', 'policy-options {\n    community {S} {\n        authentication-key {S2};\n    }\n}'),
    shape('juniper-junos', 'snmp {\n    location example-lab;\n    inactive: community {S};\n}'),
    shape('juniper-junos', 'system {\n    radius-server {\n        192.0.2.1 {\n            inactive: secret "{S2}\n{S}"; port 1812;\n        }\n    }\n}'),
    shape('juniper-junos', 'protect: community {S} {\n    authentication-key {S2};\n}'),
    shape('juniper-junos', 'community "{S}" {\n    authorization read-only;\n}'),
  ],
  // a line that starts with markup in a file that is not XML, and a value after a policy word: the finder
  // and the sanitiser read both alike
  'markup-and-policy': [
    shape('cisco-ios', 'interface Gi1\n <!-- x --> password {S}'),
    shape('cisco-nxos', 'password strength-check {S}'),
    shape('cisco-ios', 'ip bgp-community new-format {S}'),
  ],
};

/**
 * Shapes the base-against-head differential plants (mask-paths.ts `--generated`) and the planted-secret
 * run does not, by family:
 * - `url-in-value`: a URL inside a keyword value whose password is repeated later on the line. The word
 *   and message masking mask the repeat; the spans mark where each secret stands and hold no repeat, so
 *   the repeat shows in the spans projection at every version, by design.
 * - `short-pieces`: a value on its own line below a bare secret keyword whose pieces are each too short
 *   to be a secret as they stand, and long enough once a parameter prints them joined, with the quotes
 *   removed (`x="y Zq"9` prints `x=y Zq9`). A planted secret is too long to be cut so.
 * - `glued-string`: a quoted string glued to more text by `;`, before a keyword whose value is a small
 *   number, which no planted secret is.
 * - `blob-before-element`: a blob glued before a secret XML element or a URL password, whose value is
 *   repeated on a line of its own. The sanitiser replaces the blob and the value in it as one, and still
 *   replaces the repeat; the repeat stands outside every span, so the other paths show it at every
 *   version, by design.
 * - `banner-quoted-word`: banner text quoted over lines on a platform with no banner block, with a quoted
 *   word on a later line. The text is free text (every path but the sanitiser shows it at every version);
 *   the sanitiser's default mode replaces all of it.
 * - `marker-on-close`: a Junos `## SECRET-DATA` marker on the line that closes a value quoted over lines,
 *   after a name holding a quote inside a word, or on a line a value runs on to (a `\` at the end of the
 *   line above). The sanitiser replaces the value before the marker; the line read alone shows it at every
 *   version.
 * - `short-first-word`, `indented-top-level`, `community-named-community`, `id-only-value`: a value whose
 *   first word has one or two characters, an indented line the parser leaves at the top level, a community
 *   named like its keyword in an SNMP section, and a value only the node id reads (after a Unicode line
 *   separator). Words after a value that read as options, and values only a reading in context, alone or
 *   of the node id finds, show on the line paths at every version; the SARIF fingerprint hides them.
 * - `banner-brace-quote`: VyOS banner text in the brace layout holding a quoted word before more text.
 *   The text is free text, shown on the line paths; the sanitiser's default mode replaces all of it.
 * - `identity-padding`: a RouterOS user name and another name ending in base64 padding (`==`). Names are
 *   identities, not secrets; the sanitiser replaces each the same way wherever it stands.
 */
const DIFFERENTIAL_SHAPES: ReadonlyArray<readonly [family: string, shape: Shape]> = [
  ['url-in-value', shape('mikrotik-routeros', '/tool fetch password=ftp://u:{S}@h/ comment={S}')],
  ['url-in-value', shape('mikrotik-routeros', '/tool fetch url=ftp://u:{S}@h/ password=ftp://u:{S2}@h/ comment={S2}')],
  ['url-in-value', shape('mikrotik-routeros', '/tool e-mail set password=ftp://u:{S}@h/ user={S}')],
  ['short-pieces', shape('juniper-junos', 'system {\n    radius-server {\n        secret {\n            x="y Zq"9;\n        }\n    }\n}')],
  ['short-pieces', shape('juniper-junos', 'system {\n    root-authentication {\n        encrypted-password {\n            x="y simple Qa"b;\n        }\n    }\n}')],
  ['glued-string', shape('cisco-ios', '"Sx1 key";<![CDATA[Ab12Cd]]> key 5 ')],
  ['blob-before-element', shape('cisco-nxos', 'x $9$AbCd/efgH<password>{S}</password>\nlogging host {S}')],
  ['blob-before-element', shape('cisco-nxos', 'x $9$AbCd/efgH<password><![CDATA[{S}]]></password>\nlogging host {S}\n<x>{S}</x>')],
  ['blob-before-element', shape('cisco-ios', 'x $9$AbCd/efgH<community>{S}</community>\nlogging host {S}')],
  ['blob-before-element', shape('paloalto-panos', '<config>\n  <x>$9$AbCd/efgH<phash>{S}</phash></x>\n  <y>{S}</y>\n</config>')],
  ['blob-before-element', shape('cisco-ios', 'x $9$AbCd/efgH<password>{S}</password>-ftp://u:{S2}@h/x\nlogging host {S}\nlogging host {S2}')],
  ['blob-before-element', shape('cisco-ios', 'archive\n path $9$AbCd/efgH-ftp://u:{S}@192.0.2.1/cfg\nlogging host {S}')],
  ['banner-quoted-word', shape('vyos', 'set system login banner pre-login "Authorized users only.\nContact "NOC" at {S} ext {t}"')],
  ['banner-quoted-word', shape('nokia-sros', 'banner motd "Authorized users only.\nContact "NOC" {S}"')],
  ['banner-quoted-word', shape('extreme-voss', 'banner "Authorized users only.\nContact "NOC" {S}"')],
  ['marker-on-close', shape('juniper-junos', `set snmp v3 usm local-engine user o'neil authentication-sha authentication-password "{S2}\n<![CDATA[x]]> secret "{S}"; ## SECRET-DATA`)],
  ['marker-on-close', shape('juniper-junos', 'set system login user 19" authentication plain-text-password-value "{S2}\n19" {S}"; ## SECRET-DATA')],
  ['marker-on-close', shape('arista-eos', 'username u1 secret 0 "{S2}\nend of text" quit secret 0 \'{t2} \\\ncommunity {S} ## SECRET-DATA')],
  ['short-first-word', shape('cisco-ios', 'username admin password 0 my {t} {t2}')],
  ['short-first-word', shape('cisco-ios', 'key chain K\n key 1\n  key-string 0 xy {t}')],
  ['short-first-word', shape('huawei-vrp', 'aaa\n local-user admin password cipher ab {t}')],
  ['indented-top-level', shape('aruba-aosswitch', 'local-engine\n community public\n    password {S} {t}')],
  ['community-named-community', shape('juniper-junos', 'snmp {\n    community community "{S}" {\n        authorization read-only;\n    }\n}')],
  ['id-only-value', shape('cisco-nxos', 'line console\npassword {S}\nexec-timeout 5\nsnmp-server user ops network-admin auth md5 \u2028 {t} priv {t2} localizedkey\nsnmp-server user u2 network-admin auth md5 {S2}')],
  ['banner-brace-quote', shape('vyos', 'system {\n    login {\n        banner {\n            pre-login "Hello "NOC" {S} ext {t}"\n        }\n    }\n}')],
  ['banner-brace-quote', shape('vyos', 'system {\n    login {\n        banner {\n            post-login "Hello "NOC" {S} ext {t}"\n        }\n    }\n}')],
  ['identity-padding', shape('mikrotik-routeros', '/user add name={t}== group=full\n/system logging action add name=x remote={t}==')],
];

/** `count` differential-only cases from `seed`, round robin over their shapes: the family, the text and the vendor it is read as. */
export function* differentialCases(seed: number, count: number): Generator<{ family: string; vendor: string; text: string }> {
  const random = generator(seed);
  for (let i = 0; i < count; i++) {
    const [family, chosen] = DIFFERENTIAL_SHAPES[i % DIFFERENTIAL_SHAPES.length] ?? [];
    if (!family || !chosen) return;
    const first = secretFrom(random);
    const second = secretFrom(random);
    // `{t}` and `{t2}`: the nine characters after `Sx`, in lower case, as in the planted cases
    const text = chosen.text
      .replaceAll('{t2}', second.slice(2).toLowerCase())
      .replaceAll('{t}', first.slice(2).toLowerCase())
      .replaceAll('{S2}', second)
      .replaceAll('{S}', first);
    yield { family, vendor: chosen.parseAs ?? chosen.vendor, text: `${text}\n` };
  }
}

/** The families, in the order the cases go round. */
export const MASK_FAMILIES: readonly MaskFamily[] = Object.keys(SHAPES) as MaskFamily[];

/** Mulberry32: a small seeded generator. */
const generator = (seed: number): (() => number) => {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** `Sx` and nine letters and digits. */
const secretFrom = (random: () => number): string => {
  let out = 'Sx';
  for (let i = 0; i < 9; i++) out += ALNUM[Math.floor(random() * ALNUM.length)] ?? 'x';
  return out;
};

/** Eleven digits. */
const numberFrom = (random: () => number): string => {
  let out = '';
  for (let i = 0; i < 11; i++) out += String(Math.floor(random() * 10));
  return out;
};

/** Whether `word` stands in `text` as a whole word (between characters that are not letters, digits, `_` or `-`). */
export const hasWord = (text: string, word: string): boolean => {
  let at = text.indexOf(word);
  while (at >= 0) {
    const before = text[at - 1] ?? ' ';
    const after = text[at + word.length] ?? ' ';
    if (!/[\w-]/.test(before) && !/[\w-]/.test(after)) return true;
    at = text.indexOf(word, at + 1);
  }
  return false;
};

/**
 * `count` planted cases from `seed`: round robin over the families, and within each family over its
 * shapes; the secrets and the quoted names come from the seed.
 */
export function* plantedCases(seed: number, count: number): Generator<PlantedCase> {
  const random = generator(seed);
  const families = MASK_FAMILIES;
  for (let i = 0; i < count; i++) {
    const family = families[i % families.length];
    if (!family) return;
    const shapes = SHAPES[family];
    const at = Math.floor(i / families.length) % shapes.length;
    const chosen = shapes[at];
    if (!chosen) continue;
    const shapeId = `${chosen.vendor}#${shapes.slice(0, at + 1).filter((s) => s.vendor === chosen.vendor).length}`;
    // a shape with a value in one case takes that secret's letters in lower case
    const oneCase = (secret: string, token: string): string => (chosen.text.includes(token) ? `Sx${secret.slice(2).toLowerCase()}` : secret);
    const first = oneCase(secretFrom(random), '{t}');
    const second = oneCase(secretFrom(random), '{t2}');
    const name = QUOTE_NAMES[Math.floor(random() * QUOTE_NAMES.length)] ?? QUOTE_NAMES[0] ?? 'x';
    // drawn only for a shape that takes a number, so the other shapes draw as before
    const number = chosen.text.includes('{d}') ? numberFrom(random) : '';
    const secrets: string[] = [];
    const text = `${chosen.text
      .replaceAll('{N}', name)
      .replaceAll('{d}', () => {
        if (!secrets.includes(number)) secrets.push(number);
        return number;
      })
      .replaceAll('{t2}', second.slice(2))
      .replaceAll('{t}', first.slice(2))
      .replaceAll('{S2}', () => {
        if (!secrets.includes(second)) secrets.push(second);
        return second;
      })
      .replaceAll('{S}', () => {
        if (!secrets.includes(first)) secrets.push(first);
        return first;
      })}\n`;
    const shown = family === 'snmp-default' ? DEFAULT_COMMUNITIES.filter((d) => hasWord(text, d)) : [];
    yield { family, vendor: chosen.vendor, parseAs: chosen.parseAs ?? chosen.vendor, text, secrets, shown, shape: shapeId };
  }
}
