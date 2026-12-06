// packages/rule-helpers/src/huawei/helpers.ts
// Huawei VRP-specific helper functions

import type { ConfigNode } from '../../types/ConfigNode';
import { hasChildCommand, getChildCommand, getChildCommands } from '../common/helpers';

// Re-export common helpers for convenience
export { hasChildCommand, getChildCommand, getChildCommands } from '../common/helpers';

/**
 * The statement's text for matching: its id, lower-cased. Each run of spaces
 * and tabs outside quoted strings is one space there, control characters are
 * removed and the line is trimmed, so `undo  shutdown` and `undo\tshutdown`
 * read as `undo shutdown`. The helpers match on it (or on `params`), never on
 * `rawText`, which keeps the line as written.
 */
const textOf = (node: ConfigNode): string => node.id.toLowerCase();

/**
 * Check if interface is shutdown (using Huawei's 'undo shutdown' pattern)
 * In Huawei, interfaces are shutdown by default; 'undo shutdown' enables them
 */
export const isShutdown = (node: ConfigNode): boolean => {
  if (!node?.children) return true; // Default to shutdown if no children
  // Check if there's a 'shutdown' command
  const hasShutdown = node.children.some((child) => textOf(child) === 'shutdown');

  // Check if there's an 'undo shutdown' command
  const hasUndoShutdown = node.children.some((child) => textOf(child) === 'undo shutdown');

  // Shutdown if explicitly shutdown OR no undo shutdown (Huawei default is shutdown)
  return hasShutdown || !hasUndoShutdown;
};

/**
 * Check if interface is explicitly enabled (has 'undo shutdown')
 */
export const isEnabled = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child) === 'undo shutdown');
};

/**
 * Check if interface is a physical port (not Vlanif, LoopBack, NULL, Tunnel, etc.)
 */
export const isPhysicalPort = (interfaceName: string): boolean => {
  const name = interfaceName.toLowerCase();
  return (
    !name.includes('vlanif') &&
    !name.includes('loopback') &&
    !name.includes('null') &&
    !name.includes('tunnel') &&
    !name.includes('eth-trunk') &&
    !name.includes('nve') &&
    !name.includes('vbdif')
  );
};

/**
 * Check if interface is a VLAN interface (Vlanif)
 */
export const isVlanInterface = (interfaceName: string): boolean => {
  return interfaceName.toLowerCase().includes('vlanif');
};

/**
 * Check if interface is a loopback interface
 */
export const isLoopbackInterface = (interfaceName: string): boolean => {
  return interfaceName.toLowerCase().includes('loopback');
};

/**
 * Check if interface is an Eth-Trunk (LAG)
 */
export const isEthTrunk = (interfaceName: string): boolean => {
  return interfaceName.toLowerCase().includes('eth-trunk');
};

/**
 * Check if interface is configured as trunk port
 */
export const isTrunkPort = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('port link-type trunk'));
};

/**
 * Check if interface is configured as access port
 */
export const isAccessPort = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('port link-type access'));
};

/**
 * Check if interface is configured as hybrid port
 */
export const isHybridPort = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('port link-type hybrid'));
};

/**
 * Get the default VLAN for an access port
 */
export const getDefaultVlan = (node: ConfigNode): string | undefined => {
  if (!node?.children) return undefined;
  const vlanCmd = node.children.find((child) => textOf(child).startsWith('port default vlan'));

  if (vlanCmd) {
    const match = vlanCmd.id.match(/port\s+default\s+vlan\s+(\d+)/i);
    const vlan = match?.[1];
    if (vlan) {
      return vlan;
    }
  }
  return undefined;
};

/**
 * Get allowed VLANs for trunk port
 */
export const getTrunkAllowedVlans = (node: ConfigNode): string | undefined => {
  if (!node?.children) return undefined;
  const vlanCmd = node.children.find((child) => textOf(child).startsWith('port trunk allow-pass vlan'));

  if (vlanCmd) {
    const match = vlanCmd.id.match(/port\s+trunk\s+allow-pass\s+vlan\s+(.+)/i);
    const vlans = match?.[1];
    if (vlans) {
      return vlans.trim();
    }
  }
  return undefined;
};

/**
 * Check if interface has description
 */
export const hasDescription = (node: ConfigNode): boolean => {
  return hasChildCommand(node, 'description');
};

/**
 * Get interface description, as written: the line is found by its id, and the
 * text is cut from `rawText` so that spacing inside the description is kept.
 */
export const getDescription = (node: ConfigNode): string | undefined => {
  const descCmd = getChildCommand(node, 'description');
  if (descCmd?.rawText) {
    const match = descCmd.rawText.match(/description\s+(.+)/i);
    const description = match?.[1];
    if (description) {
      return description.trim();
    }
  }
  return undefined;
};

/**
 * Check if STP edge port is enabled (stp edged-port enable)
 */
export const hasStpEdgedPort = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('stp edged-port enable'));
};

/**
 * Check if port security is enabled
 */
export const hasPortSecurity = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('port-security enable'));
};

/**
 * Check if BPDU protection is enabled
 */
export const hasBpduProtection = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text.includes('stp bpdu-protection') || text.includes('bpdu-protection enable');
  });
};

/**
 * Get child command value for 'set <key> <value>' style commands: the rest of
 * the first child statement whose id starts with `command` (any case).
 */
export const getCommandValue = (node: ConfigNode, command: string): string | undefined => {
  if (!node?.children) return undefined;
  const prefix = command.toLowerCase();
  const cmd = node.children.find((child) => textOf(child).startsWith(prefix));

  if (cmd) {
    const rest = cmd.id.substring(command.length).trim();
    return rest || undefined;
  }
  return undefined;
};

/**
 * Check if SSH is enabled
 */
export const isSshEnabled = (node: ConfigNode): boolean => {
  if (!node?.id || !node?.children) return false;
  if (node.id.toLowerCase().includes('user-interface')) {
    return node.children.some((child) => {
      const text = textOf(child);
      return text.includes('protocol inbound ssh') || text === 'protocol inbound all';
    });
  }
  return false;
};

/**
 * Check if Telnet is enabled (security concern)
 */
export const isTelnetEnabled = (node: ConfigNode): boolean => {
  if (!node?.id || !node?.children) return false;
  if (node.id.toLowerCase().includes('user-interface')) {
    return node.children.some((child) => {
      const text = textOf(child);
      return (
        text.includes('protocol inbound telnet') ||
        text === 'protocol inbound all' ||
        // Default for VTY is often telnet
        (!text.includes('protocol inbound'))
      );
    });
  }
  return false;
};

/**
 * Check if authentication mode AAA is configured
 */
export const hasAaaAuthentication = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('authentication-mode aaa'));
};

/**
 * Check if password authentication is configured (less secure)
 */
export const hasPasswordAuthentication = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('authentication-mode password'));
};

/**
 * Check if idle timeout is configured
 */
export const hasIdleTimeout = (node: ConfigNode): boolean => {
  return hasChildCommand(node, 'idle-timeout');
};

/**
 * Get idle timeout value in minutes
 */
export const getIdleTimeout = (node: ConfigNode): number | undefined => {
  const timeoutCmd = getChildCommand(node, 'idle-timeout');
  if (timeoutCmd) {
    const match = timeoutCmd.id.match(/idle-timeout\s+(\d+)/i);
    const timeout = match?.[1];
    if (timeout) {
      return parseInt(timeout, 10);
    }
  }
  return undefined;
};

/**
 * Get the idle timeout as written, in minutes and seconds: `idle-timeout 0 30`
 * is 0 minutes 30 seconds, `idle-timeout 10` is 10 minutes 0 seconds. When the
 * block has several `idle-timeout` lines the last one counts (a later line
 * replaces an earlier one). Returns undefined when there is none or its values
 * are not numbers.
 */
export const getIdleTimeoutParts = (
  node: ConfigNode
): { minutes: number; seconds: number } | undefined => {
  const lines = getChildCommands(node, 'idle-timeout');
  const last = lines[lines.length - 1];
  const match = last?.id.match(/^idle-timeout\s+(\d+)(?:\s+(\d+))?(?:\s|$)/i);
  if (!match?.[1]) return undefined;
  return { minutes: parseInt(match[1], 10), seconds: match[2] ? parseInt(match[2], 10) : 0 };
};

/**
 * Check if ACL is applied inbound on user-interface
 */
export const hasAclInbound = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => /acl\s+\d+\s+inbound/.test(textOf(child)));
};

/**
 * Find a stanza by name in the configuration tree
 */
export const findStanza = (node: ConfigNode, stanzaName: string): ConfigNode | undefined => {
  if (!node?.id) return undefined;
  if (textOf(node).startsWith(stanzaName.toLowerCase())) {
    return node;
  }
  if (!node?.children) return undefined;
  for (const child of node.children) {
    const found = findStanza(child, stanzaName);
    if (found) return found;
  }
  return undefined;
};

/**
 * Find all stanzas by name in the configuration tree
 */
export const findStanzas = (node: ConfigNode, stanzaName: string): ConfigNode[] => {
  const results: ConfigNode[] = [];
  if (!node?.id) return results;
  if (textOf(node).startsWith(stanzaName.toLowerCase())) {
    results.push(node);
  }
  if (!node?.children) return results;
  for (const child of node.children) {
    results.push(...findStanzas(child, stanzaName));
  }
  return results;
};

/**
 * Check if local-user has password configured with cipher (encrypted)
 */
export const hasEncryptedPassword = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text.includes('password cipher') || text.includes('password irreversible-cipher');
  });
};

/**
 * Check if local-user has plaintext password (security concern)
 */
export const hasPlaintextPassword = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('password simple'));
};

/**
 * Get privilege level for local-user
 */
export const getPrivilegeLevel = (node: ConfigNode): number | undefined => {
  if (!node?.children) return undefined;
  const privCmd = node.children.find((child) => textOf(child).includes('privilege level'));

  if (privCmd) {
    const match = privCmd.id.match(/privilege\s+level\s+(\d+)/i);
    const level = match?.[1];
    if (level) {
      return parseInt(level, 10);
    }
  }
  return undefined;
};

// ============================================================================
// BGP Helper Functions
// ============================================================================

/**
 * Check if BGP peer has password authentication configured
 */
export const hasBgpPeerPassword = (node: ConfigNode, peerIp: string): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text.includes(`peer ${peerIp.toLowerCase()}`) && text.includes('password');
  });
};

/**
 * Check if BGP peer has keychain authentication configured
 */
export const hasBgpPeerKeychain = (node: ConfigNode, peerIp: string): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text.includes(`peer ${peerIp.toLowerCase()}`) && text.includes('keychain');
  });
};

/**
 * Check if BGP peer has GTSM (valid-ttl-hops) configured
 */
export const hasBgpPeerGtsm = (node: ConfigNode, peerIp: string): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text.includes(`peer ${peerIp.toLowerCase()}`) && text.includes('valid-ttl-hops');
  });
};

/**
 * Check if BGP peer has route-limit (maximum prefix) configured
 */
export const hasBgpPeerRouteLimit = (node: ConfigNode, peerIp: string): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text.includes(`peer ${peerIp.toLowerCase()}`) && text.includes('route-limit');
  });
};

/**
 * Check if BGP peer has prefix filtering configured (ip-prefix or route-policy)
 */
export const hasBgpPeerPrefixFilter = (node: ConfigNode, peerIp: string): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return (
      text.includes(`peer ${peerIp.toLowerCase()}`) &&
      (text.includes('ip-prefix') || text.includes('route-policy') || text.includes('filter-policy'))
    );
  });
};

/**
 * Get all BGP peer IP addresses from config
 */
export const getBgpPeers = (node: ConfigNode): string[] => {
  const peers: string[] = [];
  if (!node?.children) return peers;
  for (const child of node.children) {
    const match = child.id.match(/peer\s+([\d.]+)\s+as-number/i);
    if (match?.[1]) {
      peers.push(match[1]);
    }
  }
  return peers;
};

/**
 * Check if BGP has graceful-restart enabled
 */
export const hasBgpGracefulRestart = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text === 'graceful-restart' || text.startsWith('graceful-restart ');
  });
};

// ============================================================================
// OSPF/IS-IS Helper Functions
// ============================================================================

/**
 * Check if OSPF area has authentication configured
 */
export const hasOspfAreaAuthentication = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('authentication-mode'));
};

/**
 * Check if interface has OSPF authentication configured
 */
export const hasInterfaceOspfAuth = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('ospf authentication-mode'));
};

/**
 * Check if IS-IS has area authentication configured
 */
export const hasIsisAreaAuth = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('area-authentication-mode'));
};

/**
 * Check if IS-IS has domain authentication configured
 */
export const hasIsisDomainAuth = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('domain-authentication-mode'));
};

/**
 * Check if interface has IS-IS authentication configured
 */
export const hasInterfaceIsisAuth = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('isis authentication-mode'));
};

// ============================================================================
// VRRP Helper Functions
// ============================================================================

/**
 * Check if interface has VRRP configured
 */
export const hasVrrp = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('vrrp vrid'));
};

/**
 * Check if VRRP has authentication configured
 * In Huawei VRP, authentication can be on a single line: "vrrp vrid 1 authentication-mode md5 <key>"
 */
export const hasVrrpAuthentication = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    // Check if line contains both vrrp vrid and authentication-mode
    return text.includes('vrrp vrid') && text.includes('authentication-mode');
  });
};

/**
 * Get VRRP VRID from interface
 */
export const getVrrpVrid = (node: ConfigNode): string | undefined => {
  if (!node?.children) return undefined;
  const vrrpCmd = node.children.find((child) => textOf(child).includes('vrrp vrid'));

  if (vrrpCmd) {
    const match = vrrpCmd.id.match(/vrrp\s+vrid\s+(\d+)/i);
    if (match?.[1]) {
      return match[1];
    }
  }
  return undefined;
};

// ============================================================================
// Interface Security Helper Functions
// ============================================================================

/**
 * Check if ICMP redirect is disabled on interface
 */
export const hasIcmpRedirectDisabled = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child) === 'undo icmp redirect send');
};

/**
 * Check if directed broadcast is disabled on interface
 */
export const hasDirectedBroadcastDisabled = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text === 'undo ip directed-broadcast enable' || text === 'undo ip directed-broadcast';
  });
};

/**
 * Check if ARP proxy is disabled on interface
 */
export const hasArpProxyDisabled = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text === 'undo arp proxy enable' || text === 'undo proxy-arp';
  });
};

/**
 * Check if uRPF is enabled on interface
 */
export const hasUrpf = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => {
    const text = textOf(child);
    return text.includes('urpf strict') || text.includes('urpf loose');
  });
};

/**
 * Get uRPF mode (strict or loose)
 */
export const getUrpfMode = (node: ConfigNode): 'strict' | 'loose' | undefined => {
  if (!node?.children) return undefined;
  const urpfCmd = node.children.find((child) => textOf(child).includes('urpf'));

  if (urpfCmd) {
    const text = textOf(urpfCmd);
    if (text.includes('urpf strict')) return 'strict';
    if (text.includes('urpf loose')) return 'loose';
  }
  return undefined;
};

/**
 * Check if LLDP is disabled on interface
 */
export const hasLldpDisabled = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child) === 'undo lldp enable');
};

// ============================================================================
// NTP Helper Functions
// ============================================================================

/**
 * Check if NTP authentication is enabled
 */
export const hasNtpAuthentication = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child) === 'authentication enable');
};

/**
 * Check if NTP has authentication key configured
 */
export const hasNtpAuthKey = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('authentication-keyid'));
};

// ============================================================================
// SSH Server Helper Functions
// ============================================================================

/**
 * Check if SSH server has strong ciphers configured
 */
export const hasSshStrongCiphers = (node: ConfigNode): boolean => {
  // Check global config for ssh server cipher settings
  const text = textOf(node);
  if (text.includes('ssh server cipher')) {
    // Check for strong ciphers (aes256, aes128)
    return text.includes('aes256') || text.includes('aes128');
  }
  return false;
};

/**
 * Check for weak SSH algorithms
 */
export const hasWeakSshAlgorithms = (node: ConfigNode): boolean => {
  const text = textOf(node);
  // Check for weak algorithms like 3des, des, arcfour
  return (
    text.includes('3des') ||
    text.includes('arcfour') ||
    (text.includes('des') && !text.includes('aes') && !text.includes('3des'))
  );
};

/**
 * Check if SSH uses strong HMAC algorithms
 */
export const hasSshStrongHmac = (node: ConfigNode): boolean => {
  const text = textOf(node);
  if (text.includes('ssh server hmac')) {
    return text.includes('sha2-256') || text.includes('sha2-512');
  }
  return false;
};

/**
 * Check if SSH uses strong key exchange
 */
export const hasSshStrongKeyExchange = (node: ConfigNode): boolean => {
  const text = textOf(node);
  if (text.includes('ssh server key-exchange')) {
    return text.includes('dh-group14') || text.includes('dh-group16') || text.includes('dh-group18');
  }
  return false;
};

// ============================================================================
// CPU-Defend Helper Functions
// ============================================================================

/**
 * Check if CPU-defend policy is configured
 */
export const hasCpuDefendPolicy = (node: ConfigNode): boolean => {
  return textOf(node).startsWith('cpu-defend policy');
};

/**
 * Check if CPU-defend policy has auto-defend enabled
 */
export const hasCpuDefendAutoDefend = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child) === 'auto-defend enable');
};

/**
 * Check if CPU-defend policy is applied (the statement is `cpu-defend-policy ...`)
 */
export const isCpuDefendPolicyApplied = (node: ConfigNode): boolean => {
  return textOf(node).startsWith('cpu-defend-policy');
};

// ============================================================================
// Login Banner Helper Functions
// ============================================================================

/**
 * Check if login banner is configured
 */
export const hasLoginBanner = (node: ConfigNode): boolean => {
  return textOf(node).startsWith('header login');
};

// ============================================================================
// Service Status Helper Functions
// ============================================================================

/**
 * Check if FTP server is disabled (the statement is `undo ftp server enable`)
 */
export const isFtpDisabled = (node: ConfigNode): boolean => {
  return textOf(node) === 'undo ftp server enable';
};

/**
 * Check if HTTP server is disabled (the statement is `undo http server enable`)
 */
export const isHttpDisabled = (node: ConfigNode): boolean => {
  return textOf(node) === 'undo http server enable';
};

/**
 * Check if TFTP server is disabled (the statement is `undo tftp-server enable`)
 */
export const isTftpDisabled = (node: ConfigNode): boolean => {
  return textOf(node) === 'undo tftp-server enable';
};

/**
 * Check if IP source route is disabled (the statement is `undo ip source-route`)
 */
export const isIpSourceRouteDisabled = (node: ConfigNode): boolean => {
  return textOf(node) === 'undo ip source-route';
};

// ============================================================================
// HWTACACS Helper Functions
// ============================================================================

/**
 * Check if HWTACACS server template has shared-key configured
 */
export const hasHwtacacsSharedKey = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('shared-key cipher'));
};

/**
 * Check if HWTACACS has secondary server configured
 */
export const hasHwtacacsSecondary = (node: ConfigNode): boolean => {
  if (!node?.children) return false;
  return node.children.some((child) => textOf(child).includes('secondary'));
};
