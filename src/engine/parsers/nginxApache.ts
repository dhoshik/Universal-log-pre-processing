/**
 * @license
 * Nginx & Apache Web Server Log Parser (Combined & Common Log Format)
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class NginxApacheParser {
  /**
   * Parse Combined Log Format:
   * 127.0.0.1 - frank [10/Oct/2026:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed) return null;

    // Regex for Combined Log Format with optional referer & user-agent
    const clfRegex = /^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)(?:\s+HTTP\/([0-9.]+))?"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/;
    const match = trimmed.match(clfRegex);

    if (match) {
      const clientIp = match[1];
      const remoteUser = match[3] !== '-' ? match[3] : undefined;
      const rawTimestamp = match[4];
      const method = match[5];
      const url = match[6];
      const httpVersion = match[7];
      const statusCode = parseInt(match[8], 10);
      const bytesSent = match[9] !== '-' ? parseInt(match[9], 10) : 0;
      const referer = match[10];
      const userAgent = match[11];

      // Convert Apache timestamp "10/Oct/2026:13:55:36 -0700" to ISO
      let isoTime: string | undefined;
      try {
        const months: Record<string, string> = {
          Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
          Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12'
        };
        const parts = rawTimestamp.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/);
        if (parts) {
          const day = parts[1];
          const month = months[parts[2]] || '01';
          const year = parts[3];
          const hour = parts[4];
          const min = parts[5];
          const sec = parts[6];
          const tz = parts[7];
          const tzFormatted = `${tz.substring(0, 3)}:${tz.substring(3)}`;
          isoTime = `${year}-${month}-${day}T${hour}:${min}:${sec}${tzFormatted}`;
        }
      } catch {
        isoTime = undefined;
      }

      let severity = 'INFORMATIONAL';
      let action = 'SUCCESS';
      if (statusCode >= 500) {
        severity = 'HIGH';
        action = 'FAILURE';
      } else if (statusCode >= 400) {
        severity = 'MEDIUM';
        action = statusCode === 401 || statusCode === 403 ? 'DENY' : 'FAILURE';
      }

      return {
        timestamp: isoTime || rawTimestamp,
        source_ip: clientIp,
        username: remoteUser,
        event_type: 'http_request',
        action,
        severity,
        http_method: method,
        http_status: statusCode,
        url,
        user_agent: userAgent,
        message: `${method} ${url} HTTP/${httpVersion || '1.1'} -> ${statusCode}`,
        raw_fields: {
          client_ip: clientIp,
          ident: match[2],
          user: remoteUser,
          raw_time: rawTimestamp,
          method,
          url,
          http_version: httpVersion,
          status_code: statusCode,
          bytes: bytesSent,
          referer,
          user_agent: userAgent
        }
      };
    }

    return null;
  }
}
