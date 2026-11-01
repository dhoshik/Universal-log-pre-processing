/**
 * @license
 * Log Enrichment Module (Local Rule-Based)
 * ULPF - SIH26156 NTRO
 */

import { LogEnrichmentData, ParsedRawFields, SeverityLevel } from '../types/ulpf';

export class LogEnricher {
  /**
   * Classify IPv4 address into private, public, loopback, multicast, or invalid
   */
  public static classifyIp(ip?: string | null): 'private' | 'public' | 'loopback' | 'multicast' | 'invalid' | 'unknown' {
    if (!ip || ip.trim() === '' || ip === '-' || ip === 'null') return 'unknown';
    const cleanIp = ip.trim();

    // Check basic IPv4 regex
    const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
    const m = cleanIp.match(ipv4Regex);
    if (!m) {
      if (cleanIp === '::1' || cleanIp === 'localhost') return 'loopback';
      return 'unknown';
    }

    const oct1 = parseInt(m[1], 10);
    const oct2 = parseInt(m[2], 10);
    const oct3 = parseInt(m[3], 10);
    const oct4 = parseInt(m[4], 10);

    if (oct1 > 255 || oct2 > 255 || oct3 > 255 || oct4 > 255) return 'invalid';

    // Loopback 127.0.0.0/8
    if (oct1 === 127) return 'loopback';

    // RFC 1918 Private:
    // 10.0.0.0/8
    if (oct1 === 10) return 'private';
    // 172.16.0.0/12 (172.16 - 172.31)
    if (oct1 === 172 && oct2 >= 16 && oct2 <= 31) return 'private';
    // 192.168.0.0/16
    if (oct1 === 192 && oct2 === 168) return 'private';
    // Link-local 169.254.0.0/16
    if (oct1 === 169 && oct2 === 254) return 'private';

    // Multicast 224.0.0.0/4
    if (oct1 >= 224 && oct1 <= 239) return 'multicast';

    // 0.0.0.0 / default
    if (oct1 === 0) return 'unknown';

    return 'public';
  }

  /**
   * Standardize severity strings to enum
   */
  public static normalizeSeverity(rawSev?: string, action?: string, statusCode?: number): SeverityLevel {
    if (!rawSev) {
      if (statusCode && statusCode >= 500) return 'HIGH';
      if (statusCode && statusCode >= 400) return 'MEDIUM';
      if (action && /deny|drop|block|failure/i.test(action)) return 'MEDIUM';
      return 'INFORMATIONAL';
    }

    const s = String(rawSev).toUpperCase().trim();

    // Numeric severities (e.g. Syslog 0-7, CEF 0-10)
    const num = parseInt(s, 10);
    if (!isNaN(num)) {
      if (num >= 8) return 'CRITICAL';
      if (num >= 6) return 'HIGH';
      if (num >= 4) return 'MEDIUM';
      if (num >= 2) return 'LOW';
      return 'INFORMATIONAL';
    }

    if (s.includes('CRIT') || s.includes('EMERG') || s.includes('FATAL')) return 'CRITICAL';
    if (s.includes('HIGH') || s.includes('ERR') || s.includes('ALERT')) return 'HIGH';
    if (s.includes('MED') || s.includes('WARN')) return 'MEDIUM';
    if (s.includes('LOW') || s.includes('NOTICE')) return 'LOW';
    return 'INFORMATIONAL';
  }

  /**
   * Detect attack indicators and suspicious activity heuristics
   */
  public static enrich(parsed: ParsedRawFields | null, rawLog: string): LogEnrichmentData {
    const srcIpType = this.classifyIp(parsed?.source_ip);
    const dstIpType = this.classifyIp(parsed?.destination_ip);
    const reasons: string[] = [];
    let isSuspicious = false;
    let threatIndicator: string | null = null;

    const fullSearchText = `${rawLog} ${parsed?.url || ''} ${parsed?.message || ''}`.toLowerCase();

    // 1. SQL Injection (SQLi) check
    if (
      fullSearchText.includes('union select') ||
      fullSearchText.includes("' or 1=1") ||
      fullSearchText.includes('" or 1=1') ||
      fullSearchText.includes('information_schema') ||
      fullSearchText.includes('sleep(') ||
      fullSearchText.includes('benchmark(') ||
      fullSearchText.includes('-- -') ||
      fullSearchText.includes('exec(')
    ) {
      isSuspicious = true;
      threatIndicator = 'SQL Injection (SQLi) Pattern';
      reasons.push('Detected potential SQL injection payload in request payload or URL parameter');
    }

    // 2. Directory Path Traversal check
    if (
      fullSearchText.includes('../') ||
      fullSearchText.includes('..\\') ||
      fullSearchText.includes('%2e%2e%2f') ||
      fullSearchText.includes('/etc/passwd') ||
      fullSearchText.includes('/etc/shadow') ||
      fullSearchText.includes('win.ini')
    ) {
      isSuspicious = true;
      threatIndicator = threatIndicator || 'Directory Traversal Attempt';
      reasons.push('Detected path traversal signature attempting unauthorized file system traversal');
    }

    // 3. Command Injection / Shell Execution
    if (
      fullSearchText.includes('/bin/sh') ||
      fullSearchText.includes('/bin/bash') ||
      fullSearchText.includes('cmd.exe') ||
      fullSearchText.includes('powershell -enc') ||
      fullSearchText.includes('wget http') ||
      fullSearchText.includes('curl http')
    ) {
      isSuspicious = true;
      threatIndicator = threatIndicator || 'Remote Command Execution Probe';
      reasons.push('Detected interactive shell or binary invocation attempt in log stream');
    }

    // 4. Privileged / Root authentication failure
    if (parsed?.username === 'root' && parsed?.action === 'FAILURE') {
      isSuspicious = true;
      threatIndicator = threatIndicator || 'Targeted Root Authentication Failure';
      reasons.push('Failed logon attempt against privileged superuser (root) account');
    }

    // 5. Firewall Deny from public IP to internal services
    if (parsed?.action === 'DENY' && srcIpType === 'public' && dstIpType === 'private') {
      reasons.push('Inbound traffic from external public IP was blocked by perimeter firewall ACL');
    }

    // 6. Suspicious HTTP status codes
    if (parsed?.http_status === 403 || parsed?.http_status === 401) {
      if (srcIpType === 'public') {
        reasons.push(`Unauthorized/Forbidden client access from public address (HTTP ${parsed.http_status})`);
      }
    }

    let stdSev = this.normalizeSeverity(parsed?.severity, parsed?.action, parsed?.http_status);
    if (isSuspicious && (stdSev === 'INFORMATIONAL' || stdSev === 'LOW')) {
      stdSev = 'HIGH';
    }

    // Count how many fields were extracted vs enriched
    let extractedCount = 0;
    if (parsed?.timestamp) extractedCount++;
    if (parsed?.source_ip) extractedCount++;
    if (parsed?.source_port) extractedCount++;
    if (parsed?.destination_ip) extractedCount++;
    if (parsed?.destination_port) extractedCount++;
    if (parsed?.protocol) extractedCount++;
    if (parsed?.username) extractedCount++;
    if (parsed?.event_id) extractedCount++;
    if (parsed?.event_type) extractedCount++;
    if (parsed?.action) extractedCount++;
    if (parsed?.message) extractedCount++;
    if (parsed?.http_method) extractedCount++;
    if (parsed?.http_status) extractedCount++;
    if (parsed?.url) extractedCount++;

    const enrichedCount = 4 + reasons.length; // IP classifications, standardized severity, threat indicator, reasons

    return {
      source_ip_type: srcIpType,
      destination_ip_type: dstIpType,
      is_suspicious: isSuspicious,
      suspicious_reasons: reasons,
      threat_indicator: threatIndicator,
      standardized_severity: stdSev,
      extracted_fields_count: extractedCount,
      enriched_fields_count: enrichedCount
    };
  }
}
