/**
 * @license
 * Rule-Based Security Analysis & Threat Correlation Engine
 * ULPF - SIH26156 NTRO
 */

import { NormalizedLogRecord, SecurityAlert } from '../types/ulpf';

export class SecurityAnalysisEngine {
  /**
   * Run multi-record security analysis and return actionable alerts
   */
  public static analyze(records: NormalizedLogRecord[]): SecurityAlert[] {
    const alerts: SecurityAlert[] = [];
    if (!records || records.length === 0) return alerts;

    let alertIdSeq = 1;
    const generateId = (prefix: string) => `SEC-ALERT-${prefix}-${String(alertIdSeq++).padStart(4, '0')}`;

    // 1. RULE: Multiple Failed Login Attempts (Brute-Force Detection)
    const failedLoginsByIp: Record<string, NormalizedLogRecord[]> = {};
    const failedLoginsByUser: Record<string, NormalizedLogRecord[]> = {};

    for (const r of records) {
      const isAuthFail =
        r.event.category === 'authentication' &&
        (r.event.action === 'FAILURE' || r.event.action === 'DENY');

      if (isAuthFail) {
        if (r.source.ip) {
          if (!failedLoginsByIp[r.source.ip]) failedLoginsByIp[r.source.ip] = [];
          failedLoginsByIp[r.source.ip].push(r);
        }
        if (r.user.name) {
          if (!failedLoginsByUser[r.user.name]) failedLoginsByUser[r.user.name] = [];
          failedLoginsByUser[r.user.name].push(r);
        }
      }
    }

    // IP-based brute-force alert
    for (const [ip, events] of Object.entries(failedLoginsByIp)) {
      if (events.length >= 2) {
        const isRootTarget = events.some(e => e.user.name === 'root' || e.user.name === 'admin' || e.user.name === 'Administrator');
        alerts.push({
          id: generateId('BRUTE'),
          rule_id: 'R-AUTH-001',
          rule_name: 'Multiple Failed Authentication Attempts (Brute Force)',
          description: `Detected ${events.length} repeated failed authentication attempts originating from source IP ${ip}.${
            isRootTarget ? ' Privileged root/admin accounts were targeted.' : ''
          }`,
          severity: events.length >= 3 || isRootTarget ? 'CRITICAL' : 'HIGH',
          category: 'brute_force',
          matched_event_ids: events.map(e => e.event_id),
          source_ip: ip,
          destination_ip: events[0].destination.ip,
          username: events[0].user.name,
          timestamp: events[events.length - 1].timestamp,
          raw_evidence: events.map(e => e.raw_log),
          mitigation: 'Implement immediate fail2ban / rate-limiting drop rules for this source IP and audit credential hygiene.'
        });
      }
    }

    // User-targeted brute-force alert (if distinct from single IP)
    for (const [username, events] of Object.entries(failedLoginsByUser)) {
      if (events.length >= 2 && !alerts.some(a => a.category === 'brute_force' && a.username === username)) {
        alerts.push({
          id: generateId('USER-BRUTE'),
          rule_id: 'R-AUTH-002',
          rule_name: 'Targeted Account Password Spraying / Brute Force',
          description: `User account '${username}' experienced ${events.length} failed login attempts across sessions.`,
          severity: username === 'root' || username === 'Administrator' ? 'CRITICAL' : 'HIGH',
          category: 'brute_force',
          matched_event_ids: events.map(e => e.event_id),
          source_ip: events[0].source.ip,
          destination_ip: events[0].destination.ip,
          username,
          timestamp: events[events.length - 1].timestamp,
          raw_evidence: events.map(e => e.raw_log),
          mitigation: 'Temporarily lock account or mandate MFA re-challenge; verify if anomalous IPs are involved.'
        });
      }
    }

    // 2. RULE: Suspicious IP Addresses & External Port Scans
    const knownScannerSubnets = ['185.220.101.', '203.0.113.'];
    const suspiciousIpEvents: Record<string, NormalizedLogRecord[]> = {};

    for (const r of records) {
      const srcIp = r.source.ip;
      if (srcIp) {
        const isKnownThreatRange = knownScannerSubnets.some(subnet => srcIp.startsWith(subnet));
        const isFlaggedByEnrichment = r.enrichment.is_suspicious || r.enrichment.source_ip_type === 'invalid';
        if (isKnownThreatRange || isFlaggedByEnrichment) {
          if (!suspiciousIpEvents[srcIp]) suspiciousIpEvents[srcIp] = [];
          suspiciousIpEvents[srcIp].push(r);
        }
      }
    }

    for (const [ip, events] of Object.entries(suspiciousIpEvents)) {
      if (!alerts.some(a => a.source_ip === ip && a.category === 'suspicious_ip')) {
        alerts.push({
          id: generateId('IP-SCAN'),
          rule_id: 'R-NET-002',
          rule_name: 'Suspicious External IP / Reconnaissance Sweep',
          description: `Activity detected from known external threat/scanning IP ${ip} across ${events.length} events.`,
          severity: events.some(e => e.event.severity === 'CRITICAL' || e.event.severity === 'HIGH') ? 'HIGH' : 'MEDIUM',
          category: 'suspicious_ip',
          matched_event_ids: events.map(e => e.event_id),
          source_ip: ip,
          destination_ip: events[0].destination.ip,
          username: events[0].user.name,
          timestamp: events[events.length - 1].timestamp,
          raw_evidence: events.map(e => e.raw_log),
          mitigation: 'Block source IP at perimeter edge and check firewall ingress connection states.'
        });
      }
    }

    // 3. RULE: Unauthorized Access & Web Exploit Probes (SQLi, Directory Traversal, 401/403)
    for (const r of records) {
      const msg = `${r.raw_log} ${r.http?.url || ''} ${r.message}`.toLowerCase();

      // SQL Injection
      if (msg.includes('union select') || msg.includes("' or 1=1") || msg.includes('information_schema')) {
        alerts.push({
          id: generateId('SQLI'),
          rule_id: 'R-WEB-001',
          rule_name: 'SQL Injection (SQLi) Web Application Probe',
          description: `Potential SQL injection attempt detected targeting URL parameter or endpoint: '${r.http?.url || r.message}'`,
          severity: 'CRITICAL',
          category: 'exploit_attempt',
          matched_event_ids: [r.event_id],
          source_ip: r.source.ip,
          destination_ip: r.destination.ip,
          username: r.user.name,
          timestamp: r.timestamp,
          raw_evidence: [r.raw_log],
          mitigation: 'Verify WAF filtering, inspect database parameterization, and block attacker source IP.'
        });
      }

      // Directory Traversal
      if (msg.includes('../') || msg.includes('..\\') || msg.includes('/etc/passwd') || msg.includes('%2e%2e%2f')) {
        alerts.push({
          id: generateId('TRAV'),
          rule_id: 'R-WEB-002',
          rule_name: 'Directory Path Traversal Attempt',
          description: `Unauthorized file traversal probe attempting to read restricted operating system resources: '${r.http?.url || r.message}'`,
          severity: 'CRITICAL',
          category: 'unauthorized_access',
          matched_event_ids: [r.event_id],
          source_ip: r.source.ip,
          destination_ip: r.destination.ip,
          username: r.user.name,
          timestamp: r.timestamp,
          raw_evidence: [r.raw_log],
          mitigation: 'Validate web server root jail and verify HTTP status returned (403/404).'
        });
      }

      // Sensitive Administrative Path Probe (HTTP 401/403)
      if (r.http?.status_code === 401 || r.http?.status_code === 403) {
        if (msg.includes('/admin') || msg.includes('/config') || msg.includes('/db_dump') || msg.includes('.sql')) {
          alerts.push({
            id: generateId('UNAUTH'),
            rule_id: 'R-WEB-003',
            rule_name: 'Unauthorized Administrative Resource Access Attempt',
            description: `Unauthorized HTTP ${r.http.status_code} request blocked accessing sensitive path '${r.http.url || r.message}'`,
            severity: 'HIGH',
            category: 'unauthorized_access',
            matched_event_ids: [r.event_id],
            source_ip: r.source.ip,
            destination_ip: r.destination.ip,
            username: r.user.name,
            timestamp: r.timestamp,
            raw_evidence: [r.raw_log],
            mitigation: 'Ensure admin endpoints are restricted to internal VPN subnets with IP allowlists.'
          });
        }
      }
    }

    // 4. RULE: Firewall Blocked / Dropped Connections
    const firewallDenies = records.filter(r =>
      r.source.type === 'firewall' &&
      (r.event.action === 'DENY' || r.event.action === 'DROP' || r.event.action === 'BLOCK')
    );

    if (firewallDenies.length > 0) {
      const distinctIps = Array.from(new Set(firewallDenies.map(r => r.source.ip).filter(Boolean)));
      alerts.push({
        id: generateId('FW-DROP'),
        rule_id: 'R-FW-001',
        rule_name: 'Perimeter Firewall Blocked Connection Bursts',
        description: `Firewall dropped or denied ${firewallDenies.length} unauthorized inbound network packets across ${distinctIps.length} remote host(s).`,
        severity: firewallDenies.length >= 3 ? 'HIGH' : 'MEDIUM',
        category: 'firewall_blocked',
        matched_event_ids: firewallDenies.map(r => r.event_id),
        source_ip: distinctIps[0] || null,
        destination_ip: firewallDenies[0].destination.ip,
        username: null,
        timestamp: firewallDenies[firewallDenies.length - 1].timestamp,
        raw_evidence: firewallDenies.slice(0, 5).map(r => r.raw_log),
        mitigation: 'Confirm perimeter ACLs remain active; verify no lateral movement occurred towards internal subnets.'
      });
    }

    // 5. RULE: Unusual Login / Privileged Elevation Activity
    for (const r of records) {
      // Sudo execution or Windows special privileges
      const isPrivilegeAction =
        r.event.type === 'sudo_execution' ||
        r.event.type === 'windows_privilege_assigned' ||
        (r.user.name === 'root' && r.event.action === 'SUCCESS');

      if (isPrivilegeAction) {
        alerts.push({
          id: generateId('PRIV-ACT'),
          rule_id: 'R-AUTH-003',
          rule_name: 'Unusual Privileged Superuser Elevation / Logon',
          description: `Privileged account activity logged for user '${r.user.name || 'root'}' executing administrative commands or privileges.`,
          severity: 'MEDIUM',
          category: 'unusual_login',
          matched_event_ids: [r.event_id],
          source_ip: r.source.ip,
          destination_ip: r.destination.ip,
          username: r.user.name,
          timestamp: r.timestamp,
          raw_evidence: [r.raw_log],
          mitigation: 'Validate user authorization against scheduled change management tickets.'
        });
      }
    }

    // Sort alerts by severity: CRITICAL -> HIGH -> MEDIUM -> LOW
    const severityWeight: Record<string, number> = {
      CRITICAL: 4,
      HIGH: 3,
      MEDIUM: 2,
      LOW: 1
    };

    alerts.sort((a, b) => (severityWeight[b.severity] || 0) - (severityWeight[a.severity] || 0));

    return alerts;
  }
}
