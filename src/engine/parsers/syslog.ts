/**
 * @license
 * Syslog RFC 3164 & RFC 5424 Parser
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class SyslogParser {
  /**
   * Parse Syslog (both RFC 5424 and classic BSD RFC 3164)
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed) return null;

    // Try RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
    const rfc5424Regex = /^<(\d{1,3})>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:(\[[^\]]+\])|-)\s*(.*)$/;
    const m5424 = trimmed.match(rfc5424Regex);

    if (m5424) {
      const pri = parseInt(m5424[1], 10);
      const facility = Math.floor(pri / 8);
      const severityNum = pri % 8;
      const timestamp = m5424[2] !== '-' ? m5424[2] : undefined;
      const hostname = m5424[3] !== '-' ? m5424[3] : undefined;
      const appName = m5424[4] !== '-' ? m5424[4] : undefined;
      const procId = m5424[5] !== '-' ? m5424[5] : undefined;
      const msgId = m5424[6] !== '-' ? m5424[6] : undefined;
      const structuredData = m5424[7] || '';
      const msg = m5424[8] || '';

      const severityNames = ['EMERGENCY', 'ALERT', 'CRITICAL', 'ERROR', 'WARNING', 'NOTICE', 'INFORMATIONAL', 'DEBUG'];
      const severityStr = severityNames[severityNum] || 'INFORMATIONAL';

      // Extract IP from message or host if present
      const ipMatch = msg.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);

      return {
        timestamp,
        hostname,
        app_name: appName,
        event_id: msgId,
        event_type: `${appName || 'syslog'}:${msgId || 'event'}`,
        severity: severityStr,
        message: msg,
        source_ip: ipMatch ? ipMatch[0] : undefined,
        raw_fields: {
          pri,
          facility,
          syslog_version: '1',
          proc_id: procId,
          structured_data: structuredData,
          original_message: msg
        }
      };
    }

    // Try RFC 3164 BSD format: <PRI>? Mmm dd hh:mm:ss HOSTNAME APP[PID]: MSG
    const rfc3164Regex = /^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+(?:\d+|\s\d)\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[\s]+)(?:\[(\d+)\])?:\s*(.*)$/;
    const m3164 = trimmed.match(rfc3164Regex);

    if (m3164) {
      const pri = m3164[1] ? parseInt(m3164[1], 10) : undefined;
      const timeStr = m3164[2];
      const host = m3164[3];
      const tag = m3164[4];
      const pid = m3164[5];
      const message = m3164[6] || '';

      let severityStr = 'INFORMATIONAL';
      if (pri !== undefined) {
        const severityNum = pri % 8;
        const severityNames = ['EMERGENCY', 'ALERT', 'CRITICAL', 'ERROR', 'WARNING', 'NOTICE', 'INFORMATIONAL', 'DEBUG'];
        severityStr = severityNames[severityNum] || 'INFORMATIONAL';
      }

      // Check for IPs inside the message
      const ips = message.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
      const srcIp = ips[0];
      const dstIp = ips.length > 1 ? ips[1] : undefined;

      // Check for user
      const userMatch = message.match(/(?:user|for|by)\s+([a-zA-Z0-9_\-\.]+)/i);

      return {
        timestamp: timeStr,
        hostname: host,
        app_name: tag,
        event_type: tag,
        severity: severityStr,
        message,
        source_ip: srcIp,
        destination_ip: dstIp,
        username: userMatch ? userMatch[1] : undefined,
        raw_fields: {
          pri,
          pid,
          tag,
          host
        }
      };
    }

    // Generic fallback for plain syslog lines without standard headers
    const genericSyslog = /^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/;
    const mGen = trimmed.match(genericSyslog);
    if (mGen) {
      return {
        timestamp: mGen[1],
        hostname: mGen[2],
        message: mGen[3],
        event_type: 'syslog_message',
        severity: 'INFORMATIONAL',
        raw_fields: { raw: trimmed }
      };
    }

    return null;
  }
}
