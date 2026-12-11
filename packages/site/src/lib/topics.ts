import type { SiteRule } from './types';

const introductions = [
  {
    slug: 'telnet', label: 'Telnet',
    title: 'Telnet on network devices: how to find it and turn it off',
    description: 'Find Telnet on management lines, interfaces and device services. Compare failing and passing examples for Cisco IOS, Junos, FortiGate and more.',
    source: { title: 'RFC 3871, section 2.12.8, on protecting passwords in transit', url: 'https://www.rfc-editor.org/rfc/rfc3871.html#section-2.12.8' },
    intro: [
      'A Telnet login can expose an administrator password to someone who can read the traffic between the workstation and the device. Even a long, unique password offers little protection if an observer can copy it as you type. Commands and the output they return can reveal details about the network too.',
      'Start by checking how administrators reach the device today. Enabling SSH can leave Telnet available alongside it. Some platforms have a single server switch, while others let individual interfaces or groups of terminal lines accept different protocols. Check every path you use for management, including any separate management network.',
      'Before removing access, make sure you can open a new SSH session from an authorised workstation and perform the tasks you need. Keep a recovery path available. Then remove Telnet from the relevant settings, save the configuration and check a fresh export. Test from the management network as well. The configuration alone cannot tell you which services a remote client can actually reach.',
    ],
  },
  {
    slug: 'ssh-service', label: 'SSH service',
    title: 'SSH on network devices: check remote administrative access',
    description: 'Check how Junos, Aruba AOS-CX and AOS-Switch configure SSH access, with example configurations and links to the rules for each platform.',
    source: { title: 'RFC 4251, the SSH protocol architecture', url: 'https://www.rfc-editor.org/rfc/rfc4251.html' },
    intro: [
      'An administrator connecting to a switch needs to know which device answered and who can read the session. SSH uses a host key to identify the server and encryption to protect the traffic. If a client accepts an unexpected key without checking it, the administrator could be sending commands to the wrong system.',
      'Look at the service configuration in the context of the platform. On one device you may need to enable an SSH server in a particular routing instance. On another, the relevant check looks for an explicit command that turns SSH off. A setting for a separate service that uses SSH as its transport may leave interactive access unchanged.',
      'Use the examples to identify what the rule reads. Verify the expected host key through a trusted channel and try a new session from an authorised workstation. Check that the account has the permissions it needs before relying on this access path. Review any remaining Telnet listeners separately, since a working SSH session tells you nothing about other services.',
    ],
  },
  {
    slug: 'http-management', label: 'HTTP management',
    title: 'HTTP management on network devices: check web access',
    description: 'Review web interfaces and management APIs for unencrypted HTTP access. Compare platform examples and see which rules also flag HTTPS.',
    source: { title: 'RFC 9110, section 4.2.2, on the HTTPS scheme', url: 'https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2' },
    intro: [
      'A web console or management API can carry credentials, session tokens and configuration changes. With plain HTTP, someone on the network path may be able to read or change those messages. HTTPS protects the connection when the client verifies the identity of the server and negotiates a secure session.',
      'Check where the device listens for management requests. A working HTTPS endpoint can coexist with a plain HTTP listener. A browser that follows a redirect can also hide the fact that its first request used HTTP. Review the configuration for the web console and any separate automation API, including access allowed on individual interfaces.',
      'If nobody needs a service, consider disabling it. For an endpoint you intend to keep, check the certificate and move clients to a verified HTTPS address before removing plain HTTP access. Read the linked rule descriptions carefully. The Cisco IOS rule below flags both servers, so enabling HTTPS alone will still leave a finding. Test the management clients after any change.',
    ],
  },
];

export function publishedTopics(rules: SiteRule[]) {
  return introductions.flatMap((topic) => {
    const matching = rules.filter((rule) => rule.topic === topic.slug);
    return topic.intro.join(' ').trim() && matching.length >= 3 ? [{ ...topic, rules: matching }] : [];
  });
}

// The rule registry has only one example platform per rule. These pairs cover
// other Aruba syntaxes and the SR OS rule without a registry example.
const telnetExamples: Record<string, { id: string; fail: string; pass: string }> = {
  'aruba-aoscx': { id: 'ARU-SEC-003', fail: 'hostname core-sw-01\ntelnet server vrf mgmt', pass: 'hostname core-sw-01\nno telnet server vrf mgmt' },
  'aruba-wlc': { id: 'ARU-SEC-003', fail: 'hostname "wlc"\ntelnet cli', pass: 'hostname "wlc"\nno telnet cli' },
  'nokia-sros': {
    id: 'NOKIA-SEC-002',
    fail: 'configure {\n    system {\n        security {\n            telnet-server true\n        }\n    }\n}',
    pass: 'configure {\n    system {\n        security {\n            telnet-server false\n        }\n    }\n}',
  },
};

export function topicExamples(rules: SiteRule[], vendor: string) {
  return rules.flatMap((rule) => {
    if (!rule.vendors.includes(vendor)) return [];
    const ex = rule.examples;
    if (ex?.vendor === vendor) return [{ rule, fail: ex.fail.text, pass: ex.pass.text }];
    const extra = telnetExamples[vendor];
    return extra?.id === rule.id ? [{ rule, fail: extra.fail, pass: extra.pass }] : [];
  });
}
