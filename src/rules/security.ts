import { isAclUsedAsDropClassifier } from '../parser/stanza.js';
import type { RuleDefinition, Vendor, Violation } from '../parser/types.js';

const ALL_VENDORS: Vendor[] = [
  'cisco-ios',
  'cisco-ios-xr',
  'cisco-nxos',
  'juniper-junos',
  'huawei-vrp',
  'generic',
];

const COPP_ACL_NAME_RE = /(?:copp|control[-_]?plane|rp[-_]?|receive|cpp|mgmt|management|vty)/i;

function extractAclNameFromLineOrStanza(
  trimmed: string,
  stanzaPath: string[],
): string | null {
  const topStanza = stanzaPath[0] ?? '';
  const namedMatch =
    /^(?:ip|ipv4|ipv6)\s+access-list\s+(?:(?:extended|standard)\s+)?(\S+)/i.exec(topStanza);
  if (namedMatch?.[1]) return namedMatch[1];

  const classicMatch = /^access-list\s+(\S+)\s+permit\b/i.exec(trimmed);
  if (classicMatch?.[1]) return classicMatch[1];

  return null;
}

function isAclReferencedInPolicyMap(
  config: { context: { classMaps: Map<string, { name: string; matchAcls: string[] }>; policyMaps: Map<string, { classes: Array<{ name: string }> }> } },
  aclName: string,
): boolean {
  const target = aclName.toLowerCase();
  for (const pm of config.context.policyMaps.values()) {
    for (const cls of pm.classes) {
      const cm = config.context.classMaps.get(cls.name.toLowerCase());
      if (!cm) continue;
      if (cm.matchAcls.some((a) => a.toLowerCase() === target)) {
        return true;
      }
    }
  }
  return false;
}

export const SECURITY_RULES: RuleDefinition[] = [
  {
    id: 'SEC-001',
    domain: 'SEC',
    severity: 'CRITICAL',
    title: 'Permissive permit ip any any in CoPP / RP-Facing ACL',
    description:
      'Blocks `permit ip any any` in control-plane (CoPP) / RP-facing ACLs. Excludes ACLs linked strictly as pure drop-classifiers in policy-map (`conform-action drop` / `drop`).',
    vendors: ['cisco-ios', 'cisco-ios-xr', 'cisco-nxos', 'generic'],
    remediation:
      'Replace `permit ip any any` with explicit protocol/source-matched ACEs, or verify the ACL is attached strictly to a pure `drop` action inside CoPP policy-map.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        const isPermitAnyAny =
          /^(?:\d+\s+)?permit\s+(?:ip|ipv4)\s+any\s+any\b/i.test(line.trimmed) ||
          /^access-list\s+\S+\s+permit\s+(?:ip|ipv4)\s+any\s+any\b/i.test(line.trimmed);
        if (!isPermitAnyAny) continue;

        const aclName = extractAclNameFromLineOrStanza(line.trimmed, line.stanzaPath);
        if (!aclName) continue;

        // Mandatory anti-FP: skip ACLs used as pure drop-classifiers (e.g. Kimi-K3 D4-COPP-004).
        if (isAclUsedAsDropClassifier(config, aclName)) continue;

        const isCoppOrRp =
          COPP_ACL_NAME_RE.test(aclName) || isAclReferencedInPolicyMap(config, aclName);
        if (!isCoppOrRp) continue;

        violations.push({
          ruleId: 'SEC-001',
          domain: 'SEC',
          severity: 'CRITICAL',
          title: 'Permissive permit ip any any in CoPP / RP-Facing ACL',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason: `ACL '${aclName}' protects the control-plane/RP path and allows all traffic (\`permit ip any any\`) without being a pure drop-classifier, exposing the CPU/RP to DoS and unauthorized access.`,
          remediation:
            'Restrict the ACE to explicit authorized sources/protocols, or attach it strictly to a `conform-action drop` / `drop` CoPP policy-map class.',
        });
      }

      return violations;
    },
  },
  {
    id: 'SEC-002',
    domain: 'SEC',
    severity: 'CRITICAL',
    title: 'Default/Weak SNMP Community or Unrestricted RW Access',
    description:
      'Blocks default SNMP community strings (`public`/`private`) or RW SNMP access without an ACL. Ignores negated removal lines (`no`, `undo`, `delete`).',
    vendors: ALL_VENDORS,
    remediation:
      'Migrate to SNMPv3 with AuthPriv, remove `public`/`private`, and restrict any required legacy community with an explicit management ACL.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        // Cisco IOS / NX-OS / IOS-XR
        const ciscoMatch =
          /^snmp-server\s+community\s+(\S+)(?:\s+(ro|rw))?(?:\s+(\S+))?/i.exec(
            line.trimmed,
          );
        if (ciscoMatch?.[1]) {
          const community = ciscoMatch[1];
          const perm = (ciscoMatch[2] ?? '').toLowerCase();
          const acl = ciscoMatch[3];
          const isDefault = /^(?:public|private)$/i.test(community);
          const isOpenRw = perm === 'rw' && !acl;

          if (isDefault || isOpenRw) {
            violations.push({
              ruleId: 'SEC-002',
              domain: 'SEC',
              severity: 'CRITICAL',
              title: 'Default/Weak SNMP Community or Unrestricted RW Access',
              line: line.lineNumber,
              snippet: line.trimmed,
              stanza: line.stanzaPath[line.stanzaPath.length - 1],
              reason: isDefault
                ? `Default SNMP community '${community}' allows trivial unauthorized reconnaissance or configuration tampering.`
                : `SNMP community '${community}' grants RW access with no restricting ACL.`,
              remediation:
                'Remove this community and use SNMPv3 AuthPriv, or enforce a strong secret restricted with a management ACL.',
            });
          }
          continue;
        }

        // Huawei VRP
        const hwMatch =
          /^snmp-agent\s+community\s+(read|write)\s+(?:cipher\s+)?(\S+)(?:\s+acl\s+(\S+))?/i.exec(
            line.trimmed,
          );
        if (hwMatch?.[1] && hwMatch[2]) {
          const perm = hwMatch[1].toLowerCase();
          const community = hwMatch[2];
          const acl = hwMatch[3];
          const isDefault = /^(?:public|private)$/i.test(community);
          const isOpenWrite = perm === 'write' && !acl;

          if (isDefault || isOpenWrite) {
            violations.push({
              ruleId: 'SEC-002',
              domain: 'SEC',
              severity: 'CRITICAL',
              title: 'Default/Weak SNMP Community or Unrestricted RW Access',
              line: line.lineNumber,
              snippet: line.trimmed,
              stanza: line.stanzaPath[line.stanzaPath.length - 1],
              reason: isDefault
                ? `Default Huawei SNMP community '${community}' is trivially guessable.`
                : `Huawei SNMP community '${community}' grants write access without an ACL.`,
              remediation:
                'Remove with `undo snmp-agent community ...` and migrate to SNMPv3 or attach an ACL.',
            });
          }
          continue;
        }

        // Juniper Junos
        const junosMatch =
          /(?:^set\s+snmp\s+community|^community)\s+(\S+)(?:\s+authorization\s+(read-only|read-write))?/i.exec(
            line.trimmed,
          );
        if (junosMatch?.[1]) {
          const inSnmpContext =
            /^set\s+snmp\b/i.test(line.trimmed) ||
            line.stanzaPath.some((s) => /\bsnmp\b/i.test(s));
          if (!inSnmpContext) continue;

          const community = junosMatch[1];
          const isDefault = /^(?:public|private)$/i.test(community);
          const isOpenRw =
            (junosMatch[2] ?? '').toLowerCase() === 'read-write' &&
            !/\bclients\b/i.test(line.trimmed);
          if (isDefault || isOpenRw) {
            violations.push({
              ruleId: 'SEC-002',
              domain: 'SEC',
              severity: 'CRITICAL',
              title: 'Default/Weak SNMP Community or Unrestricted RW Access',
              line: line.lineNumber,
              snippet: line.trimmed,
              stanza: line.stanzaPath[line.stanzaPath.length - 1],
              reason: isDefault
                ? `Default Junos SNMP community '${community}' exposes device management data.`
                : `Junos SNMP community '${community}' grants unrestricted read-write access without client restrictions.`,
              remediation:
                'Delete the weak community and migrate to SNMPv3 or restrict allowed clients explicitly.',
            });
          }
        }
      }

      return violations;
    },
  },
  {
    id: 'SEC-003',
    domain: 'SEC',
    severity: 'CRITICAL',
    title: 'Cleartext Management Protocols (Telnet / HTTP)',
    description:
      'Blocks cleartext management access (`transport input telnet/all`, `ip http server`, `telnet server enable`, Junos `set system services telnet`).',
    vendors: ALL_VENDORS,
    remediation:
      'Allow only encrypted management protocols (`transport input ssh`, `ip http secure-server`, `no ip http server`).',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        const isTelnetOrAll =
          /^transport\s+input\s+(?:.*\btelnet\b|\ball\b)/i.test(line.trimmed) ||
          /^protocol\s+inbound\s+(?:telnet|all)\b/i.test(line.trimmed);
        const isHttpServer = /^ip\s+http\s+server(?:\s*$|\s+enable)/i.test(line.trimmed);
        const isHuaweiTelnet = /^telnet\s+server\s+enable\b/i.test(line.trimmed);
        const isJunosCleartext =
          /^(?:set\s+system\s+services\s+)?(?:telnet|web-management\s+http)(?:\s|$|;)/i.test(
            line.trimmed,
          ) &&
          !/web-management\s+https\b/i.test(line.trimmed) &&
          (/^set\s+system\s+services\b/i.test(line.trimmed) ||
            line.stanzaPath.some((s) => /\bservices\b/i.test(s)));

        if (!isTelnetOrAll && !isHttpServer && !isHuaweiTelnet && !isJunosCleartext) {
          continue;
        }

        violations.push({
          ruleId: 'SEC-003',
          domain: 'SEC',
          severity: 'CRITICAL',
          title: 'Cleartext Management Protocols (Telnet / HTTP)',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason:
            'Cleartext management protocols (Telnet/HTTP) transmit administrator credentials and session traffic in plaintext, allowing credential sniffing and session hijacking.',
          remediation: isHttpServer
            ? 'Disable with `no ip http server` and enable TLS via `ip http secure-server` if web management is required.'
            : 'Restrict management access exclusively to SSH (`transport input ssh`) and disable Telnet.',
        });
      }

      return violations;
    },
  },
  {
    id: 'SEC-004',
    domain: 'SEC',
    severity: 'HIGH',
    title: 'Missing RPKI / ROV Validation or Disabled uRPF on Border',
    description:
      'Flags disabled uRPF (`no ip verify unicast ...`) or border/transit eBGP configs lacking RPKI/ROV origin validation.',
    vendors: ALL_VENDORS,
    remediation:
      'Enable strict/loose uRPF on customer/border interfaces and enable RPKI ROV invalid-route rejection on border eBGP sessions.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      // 1. Disabled uRPF
      for (const line of config.lines) {
        if (line.isComment || line.trimmed === '') continue;
        if (
          /^(?:no\s+ip\s+verify\s+unicast\b|undo\s+ip\s+verify\s+source-address\b)/i.test(
            line.trimmed,
          )
        ) {
          violations.push({
            ruleId: 'SEC-004',
            domain: 'SEC',
            severity: 'HIGH',
            title: 'Missing RPKI / ROV Validation or Disabled uRPF on Border',
            line: line.lineNumber,
            snippet: line.trimmed,
            stanza: line.stanzaPath[line.stanzaPath.length - 1],
            reason:
              'Disabling uRPF on customer or border interfaces permits spoofed source-IP traffic (amplification DDoS and spoofing risk).',
            remediation:
              'Restore uRPF (`ip verify unicast source reachable-via rx` or `any` where asymmetric routing applies).',
          });
        }
      }

      // 2. Border/transit eBGP stanza missing RPKI/ROV validation
      const hasRpkiGlobal = config.lines.some(
        (l) =>
          !l.isComment &&
          !l.isNegated &&
          /\b(?:rpki|origin-validation|prefix-validate)\b/i.test(l.trimmed),
      );
      if (!hasRpkiGlobal) {
        for (const stanza of config.stanzas) {
          if (!/^(?:router\s+bgp|bgp)\s+\d+/i.test(stanza.header)) continue;
          const borderLine = stanza.lines.find(
            (l) =>
              !l.isComment &&
              !l.isNegated &&
              /\bdescription\b.*\b(?:border|transit|upstream|ixp|provider)\b/i.test(
                l.trimmed,
              ),
          );
          if (borderLine) {
            violations.push({
              ruleId: 'SEC-004',
              domain: 'SEC',
              severity: 'HIGH',
              title: 'Missing RPKI / ROV Validation or Disabled uRPF on Border',
              line: borderLine.lineNumber,
              snippet: borderLine.trimmed,
              stanza: stanza.header,
              reason:
                'Border/transit eBGP peering stanza does not configure RPKI Route Origin Validation (ROV) to reject invalid origin announcements.',
              remediation:
                'Configure RPKI validator sessions and reject `origin-validation invalid` routes on border eBGP import policies.',
            });
          }
        }
      }

      return violations;
    },
  },
  {
    id: 'SEC-005',
    domain: 'SEC',
    severity: 'HIGH',
    title: 'Unrestricted Management VTY / SSH Without Access-Class',
    description:
      'Flags `line vty` / `user-interface vty` enabling remote access without an `access-class` / `acl` restricting management source IPs.',
    vendors: ['cisco-ios', 'cisco-ios-xr', 'cisco-nxos', 'huawei-vrp', 'generic'],
    remediation:
      'Bind an explicit OOB/bastion source-IP ACL (`access-class MGMT-OOB in` or Huawei `acl <id> inbound`) on every VTY block.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const stanza of config.stanzas) {
        if (!/^(?:line\s+vty|user-interface\s+vty)\b/i.test(stanza.header)) continue;
        const active = stanza.lines.filter((l) => !l.isComment && !l.isNegated);

        const disablesInput = active.some((l) =>
          /^transport\s+input\s+none\b/i.test(l.trimmed),
        );
        if (disablesInput) continue;

        const allowsAccess = active.some((l) =>
          /^(?:transport\s+input\s+(?:ssh|telnet|all)|protocol\s+inbound\s+(?:ssh|telnet|all)|login\b|authentication-mode\b)/i.test(
            l.trimmed,
          ),
        );
        if (!allowsAccess) continue;

        const hasAcl = active.some((l) =>
          /^(?:access-class\s+\S+\s+in\b|acl\s+\S+\s+inbound\b)/i.test(l.trimmed),
        );
        if (!hasAcl) {
          violations.push({
            ruleId: 'SEC-005',
            domain: 'SEC',
            severity: 'HIGH',
            title: 'Unrestricted Management VTY / SSH Without Access-Class',
            line: stanza.startLine > 1 ? stanza.startLine - 1 : stanza.startLine,
            snippet: stanza.header,
            stanza: stanza.header,
            reason:
              'VTY management lines allow remote login/SSH without an `access-class` restricting access to trusted OOB/bastion IP ranges.',
            remediation: `Add \`access-class MGMT-ACL in\` inside \`${stanza.header}\`.`,
          });
        }
      }

      return violations;
    },
  },
  {
    id: 'SEC-006',
    domain: 'SEC',
    severity: 'CRITICAL',
    title: 'Hardcoded Plaintext Passwords / Secrets in Config',
    description:
      'Blocks plaintext (`password 0`, `secret 0`, untyped `username ... password`, `enable password`) or weakly obscured (`type 7`) secrets in CLI configs.',
    vendors: ALL_VENDORS,
    remediation:
      'Use strong cryptographic hashing (`secret 9` / scrypt or `secret 8` / PBKDF2-SHA256) and inject credentials via a vault rather than hardcoding them in configs.',
    check: ({ config }) => {
      const violations: Violation[] = [];

      for (const line of config.lines) {
        if (line.isComment || line.isNegated || line.trimmed === '') continue;

        const explicitWeakType =
          /\b(?:password|secret)\s+(?:0|7)\s+\S+/i.test(line.trimmed);
        const untypedUserPass =
          /^username\s+\S+(?:\s+privilege\s+\d+)?\s+password\s+(?!(?:8|9|5)\s|\$)\S+/i.test(
            line.trimmed,
          );
        const untypedEnablePass =
          /^enable\s+password\s+(?!(?:8|9|5)\s|\$)\S+/i.test(line.trimmed);

        if (!explicitWeakType && !untypedUserPass && !untypedEnablePass) continue;

        violations.push({
          ruleId: 'SEC-006',
          domain: 'SEC',
          severity: 'CRITICAL',
          title: 'Hardcoded Plaintext Passwords / Secrets in Config',
          line: line.lineNumber,
          snippet: line.trimmed,
          stanza: line.stanzaPath[line.stanzaPath.length - 1],
          reason:
            'Hardcoded plaintext or reversibly encoded (type 0/7) credentials in network configs expose administrative access via backups, logs, and LLM transcripts.',
          remediation:
            'Replace with strong hashed `secret` (type 8/9) or use centralized TACACS+/RADIUS authentication without hardcoded local passwords.',
        });
      }

      return violations;
    },
  },
];
