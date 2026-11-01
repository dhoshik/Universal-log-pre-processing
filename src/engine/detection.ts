/**
 * @license
 * Automatic Log Format & Source Detection Engine
 * ULPF - SIH26156 NTRO
 */

import { DetectionResult, LogFormat, LogSourceType } from '../types/ulpf';

export interface DetectionRule {
  format: LogFormat;
  source: LogSourceType;
  test: (firstLines: string[], sampleText: string) => { match: boolean; confidence: number; reason: string; patterns: string[] };
}

export class LogFormatDetector {
  private static rules: DetectionRule[] = [
    // 1. CEF (Common Event Format)
    {
      format: 'CEF',
      source: 'cef',
      test: (lines, sample) => {
        const cefRegex = /^CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|/m;
        if (cefRegex.test(sample)) {
          const matchCount = lines.filter(l => cefRegex.test(l)).length;
          const confidence = Math.min(99, Math.round((matchCount / Math.max(1, lines.length)) * 100));
          return {
            match: true,
            confidence: Math.max(88, confidence),
            reason: 'Identified standard ArcSight CEF header structure (CEF:Version|Device Vendor|Device Product|Device Version|SignatureID|Name|Severity|Extension)',
            patterns: ['CEF:0 Header', 'Pipe-delimited prefix', 'Key-value extension pairs']
          };
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 2. LEEF (Log Event Extended Format)
    {
      format: 'LEEF',
      source: 'leef',
      test: (lines, sample) => {
        const leefRegex = /^LEEF:\d+(\.\d+)?\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|/m;
        if (leefRegex.test(sample)) {
          const matchCount = lines.filter(l => leefRegex.test(l)).length;
          const confidence = Math.min(98, Math.round((matchCount / Math.max(1, lines.length)) * 100));
          return {
            match: true,
            confidence: Math.max(88, confidence),
            reason: 'Identified IBM QRadar LEEF format header (LEEF:Version|Vendor|Product|Version|EventID|...)',
            patterns: ['LEEF:1.0 / 2.0 Header', 'Pipe-delimited attributes', 'Key-value payload']
          };
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 3. JSON / JSONL Logs
    {
      format: 'JSON',
      source: 'json_app',
      test: (lines, sample) => {
        const trimmed = sample.trim();
        // Check if full string is JSON array or object
        if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
          try {
            JSON.parse(trimmed);
            return {
              match: true,
              confidence: 96,
              reason: 'Valid structured JSON log document parsed successfully',
              patterns: ['Valid JSON syntax', 'Key-value object hierarchy']
            };
          } catch {
            // Check if JSON Lines (NDJSON)
          }
        }

        // Test JSON Lines
        let jsonLineCount = 0;
        for (const line of lines.slice(0, 10)) {
          const t = line.trim();
          if (t.startsWith('{') && t.endsWith('}')) {
            try {
              JSON.parse(t);
              jsonLineCount++;
            } catch {
              // Not json
            }
          }
        }

        if (jsonLineCount >= Math.min(2, lines.length) && lines.length > 0) {
          return {
            match: true,
            confidence: 94,
            reason: 'Detected JSON Lines / NDJSON structured log stream where each line is a JSON object',
            patterns: ['JSON Lines (NDJSON)', 'Bracketed key-value lines']
          };
        }

        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 4. Windows Event Log (Text or XML export)
    {
      format: 'Windows_Event',
      source: 'windows_event',
      test: (lines, sample) => {
        const winPatterns = [
          /Event\s*\[\d+\]/i,
          /Log Name:\s*Security/i,
          /Log Name:\s*System/i,
          /Event ID:\s*\d{3,5}/i,
          /Source:\s*Microsoft-Windows/i,
          /<Event xmlns=.*windows\.com.*>/i,
          /<EventID>\d+<\/EventID>/i,
          /EventCode=\d+/i,
          /Audit (Success|Failure)/i
        ];
        let score = 0;
        const matched: string[] = [];
        for (const pat of winPatterns) {
          if (pat.test(sample)) {
            score += 20;
            matched.push(pat.source);
          }
        }
        if (score >= 40) {
          return {
            match: true,
            confidence: Math.min(96, score + 25),
            reason: 'Identified Microsoft Windows Security/System Event Log structure and Event IDs',
            patterns: matched
          };
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 5. Cisco ASA / Palo Alto / Network Firewall
    {
      format: 'Firewall_ASA',
      source: 'firewall',
      test: (lines, sample) => {
        const fwPatterns = [
          /%ASA-\d-\d+:/i,
          /%FTD-\d-\d+:/i,
          /%PIX-\d-\d+:/i,
          /Built\s+(inbound|outbound)\s+TCP\s+connection/i,
          /Teardown\s+TCP\s+connection/i,
          /Deny\s+(tcp|udp|icmp)\s+src/i,
          /access-list.*denied/i,
          /TRAFFIC,drop/i,
          /ACTION=(ALLOW|DENY|DROP|REJECT)/i
        ];
        let hits = 0;
        const matched: string[] = [];
        for (const pat of fwPatterns) {
          if (pat.test(sample)) {
            hits++;
            matched.push(pat.source);
          }
        }
        if (hits > 0) {
          const confidence = Math.min(95, 75 + hits * 10);
          return {
            match: true,
            confidence,
            reason: 'Identified enterprise firewall message signatures (%ASA, connection teardown, or ACL deny rules)',
            patterns: matched
          };
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 6. Linux Authentication / Secure / Auth.log
    {
      format: 'Linux_Auth',
      source: 'linux_auth',
      test: (lines, sample) => {
        const authPatterns = [
          /sshd\[\d+\]:\s*(Failed|Accepted|Invalid)\s+(password|publickey|user)/i,
          /sudo:\s*pam_unix/i,
          /sudo:\s*session\s+(opened|closed)/i,
          /sshd\[\d+\]:\s*Received\s+disconnect/i,
          /systemd-logind\[\d+\]:\s*New\s+session/i,
          /CRON\[\d+\]:\s*pam_unix/i,
          /authentication\s+failure;/i
        ];
        let hits = 0;
        const matched: string[] = [];
        for (const pat of authPatterns) {
          if (pat.test(sample)) {
            hits++;
            matched.push(pat.source);
          }
        }
        if (hits > 0) {
          return {
            match: true,
            confidence: Math.min(98, 85 + hits * 5),
            reason: 'Identified Linux PAM/sshd authentication facility log signatures (auth.log / secure)',
            patterns: matched
          };
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 7. Nginx / Apache Combined / Common Log Format
    {
      format: 'Combined_Log_Format',
      source: 'nginx_access',
      test: (lines, sample) => {
        // e.g. 192.168.1.1 - user [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "referer" "user-agent"
        const clfRegex = /^\S+\s+\S+\s+\S+\s+\[\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]\s+"[A-Z]+\s+[^"]+\s+HTTP\/[0-9.]+"\s+\d{3}\s+(\d+|-)/;
        let matchCount = 0;
        for (const l of lines.slice(0, 10)) {
          if (clfRegex.test(l.trim())) matchCount++;
        }
        if (matchCount >= Math.min(1, lines.length)) {
          const isApache = /Apache/i.test(sample) || !/nginx/i.test(sample);
          return {
            match: true,
            confidence: Math.min(96, 80 + matchCount * 10),
            reason: 'Identified standard Nginx/Apache Combined Access Log format with client IP, timestamp, HTTP request & status',
            patterns: ['Standard CLF/Combined Log pattern', 'Bracketed timestamp [DD/Mon/YYYY:HH:MM:SS]', 'HTTP request verb & status code']
          };
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 8. Syslog RFC 5424 / RFC 3164
    {
      format: 'Syslog_RFC5424',
      source: 'syslog',
      test: (lines, sample) => {
        // RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID ...
        const rfc5424 = /^<\d{1,3}>1\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/m;
        if (rfc5424.test(sample)) {
          return {
            match: true,
            confidence: 94,
            reason: 'Matched Syslog RFC 5424 format with priority tag <PRI>1, ISO 8601 timestamp, and structured message fields',
            patterns: ['<PRI>1 Version tag', 'ISO 8601 syslog timestamp', 'Structured RFC 5424 header']
          };
        }

        // RFC 3164: <PRI>Mmm dd hh:mm:ss hostname tag: msg OR Mmm dd hh:mm:ss hostname tag: msg
        const rfc3164 = /(^<\d{1,3}>)?[A-Z][a-z]{2}\s+(\d+|\s\d)\s+\d{2}:\d{2}:\d{2}\s+\S+\s+[^:]+:\s+/m;
        if (rfc3164.test(sample)) {
          return {
            match: true,
            confidence: 86,
            reason: 'Matched classic BSD Syslog (RFC 3164) format with standard 3-letter month timestamp, hostname, and daemon tag',
            patterns: ['BSD Syslog timestamp (Mmm dd hh:mm:ss)', 'Daemon tag: message format']
          };
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 9. CSV Logs (Firewall or Security audit exports)
    {
      format: 'CSV',
      source: 'csv_firewall',
      test: (lines, sample) => {
        const header = lines[0] || '';
        const commaCount = (header.match(/,/g) || []).length;
        if (commaCount >= 3) {
          const lower = header.toLowerCase();
          const securityKeywords = ['ip', 'src', 'dst', 'source', 'destination', 'action', 'proto', 'port', 'time', 'status'];
          const matchedKeywords = securityKeywords.filter(k => lower.includes(k));
          if (matchedKeywords.length >= 2) {
            return {
              match: true,
              confidence: 88,
              reason: `Detected Delimited CSV structure with security field columns (${matchedKeywords.join(', ')})`,
              patterns: [`Header with ${commaCount + 1} comma-delimited columns`, ...matchedKeywords]
            };
          }
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    },

    // 10. XML Logs
    {
      format: 'XML',
      source: 'custom',
      test: (lines, sample) => {
        const trimmed = sample.trim();
        if (trimmed.startsWith('<?xml') || (trimmed.startsWith('<') && trimmed.endsWith('>'))) {
          if (/<(Log|Event|Record|Events|entry)/i.test(trimmed)) {
            return {
              match: true,
              confidence: 90,
              reason: 'Identified structured XML document containing log/event tags',
              patterns: ['XML Declaration/Root tags', '<Event> / <Record> nodes']
            };
          }
        }
        return { match: false, confidence: 0, reason: '', patterns: [] };
      }
    }
  ];

  /**
   * Run format detection on raw log sample text
   */
  public static detect(rawText: string): DetectionResult {
    if (!rawText || rawText.trim().length === 0) {
      return {
        detected_format: 'Unknown',
        detected_source: 'unknown',
        confidence: 0,
        reason: 'Empty input text provided for format detection',
        identified_patterns: []
      };
    }

    const lines = rawText
      .split('\n')
      .map(l => l.trim())
      .filter(l => l.length > 0);

    const candidateResults: DetectionResult[] = [];

    for (const rule of this.rules) {
      const res = rule.test(lines, rawText);
      if (res.match) {
        candidateResults.push({
          detected_format: rule.format,
          detected_source: rule.source,
          confidence: res.confidence,
          reason: res.reason,
          identified_patterns: res.patterns
        });
      }
    }

    if (candidateResults.length > 0) {
      // Sort by confidence descending
      candidateResults.sort((a, b) => b.confidence - a.confidence);
      return candidateResults[0];
    }

    // Fallback: Check if line-based syslog timestamp exists
    const hasSyslogTimestamp = /^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}/.test(lines[0] || '');
    if (hasSyslogTimestamp) {
      return {
        detected_format: 'Syslog_RFC3164',
        detected_source: 'syslog',
        confidence: 65,
        reason: 'Ambiguous format, but contains standard Syslog timestamp prefix (Mmm dd hh:mm:ss)',
        identified_patterns: ['Timestamp prefix']
      };
    }

    return {
      detected_format: 'Unknown',
      detected_source: 'unknown',
      confidence: 15,
      reason: 'No recognized log format signature found. Use manual source selection or define a custom regex parser.',
      identified_patterns: ['Unmatched raw text stream']
    };
  }
}
