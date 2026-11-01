/**
 * @license
 * Microsoft Windows Security Event Log Parser (Text & XML exports)
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class WindowsEventParser {
  /**
   * Parse Windows Event logs (both formatted text key-values and single-line/multi-line representations)
   * e.g. EventID: 4625, Account Name: Administrator, Failure Reason: Unknown user name or bad password, Source Network Address: 192.168.1.50, Source Port: 49832
   * e.g. <Event><System><EventID>4624</EventID><TimeCreated SystemTime="2026-11-01T04:12:00Z"/>...</System>...</Event>
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed) return null;

    // Check if XML format
    if (trimmed.startsWith('<Event') || trimmed.includes('<EventID>')) {
      const eventIdM = trimmed.match(/<EventID[^>]*>(\d+)<\/EventID>/);
      const timeM = trimmed.match(/SystemTime=["']([^"']+)["']/);
      const userM = trimmed.match(/<Data Name=["']TargetUserName["']>([^<]+)<\/Data>/) || trimmed.match(/<Data Name=["']SubjectUserName["']>([^<]+)<\/Data>/);
      const ipM = trimmed.match(/<Data Name=["']IpAddress["']>([^<]+)<\/Data>/);
      const portM = trimmed.match(/<Data Name=["']IpPort["']>([^<]+)<\/Data>/);

      const eventId = eventIdM ? eventIdM[1] : undefined;
      const desc = WindowsEventParser.getEventDescription(eventId);

      return {
        timestamp: timeM ? timeM[1] : undefined,
        event_id: eventId,
        event_type: desc.type,
        action: desc.action,
        severity: desc.severity,
        username: userM ? userM[1] : undefined,
        source_ip: ipM && ipM[1] !== '-' ? ipM[1] : undefined,
        source_port: portM && portM[1] !== '-' ? parseInt(portM[1], 10) : undefined,
        message: desc.name,
        raw_fields: { xml: trimmed }
      };
    }

    // Check single-line or key-value delimited Windows log
    const eventIdMatch = trimmed.match(/(?:Event\s*ID|EventCode|EventID)[:=]\s*(\d+)/i);
    if (eventIdMatch) {
      const eventId = eventIdMatch[1];
      const desc = WindowsEventParser.getEventDescription(eventId);

      // Extract username
      const userMatch = trimmed.match(/(?:Account Name|Target User Name|TargetUserName|User)[:=]\s*([^\s,;]+)/i);
      // Extract IP
      const ipMatch = trimmed.match(/(?:Source Network Address|Source Address|Client Address|IpAddress|Workstation IP)[:=]\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/i);
      // Extract Port
      const portMatch = trimmed.match(/(?:Source Port|IpPort)[:=]\s*(\d+)/i);
      // Extract Timestamp
      const timeMatch = trimmed.match(/(?:Date|Time|TimeCreated)[:=]\s*([0-9\-\:T\s\.Z]+)/i);

      return {
        timestamp: timeMatch ? timeMatch[1].trim() : undefined,
        event_id: eventId,
        event_type: desc.type,
        action: desc.action,
        severity: desc.severity,
        username: userMatch ? userMatch[1] : undefined,
        source_ip: ipMatch ? ipMatch[1] : undefined,
        source_port: portMatch ? parseInt(portMatch[1], 10) : undefined,
        message: desc.name,
        raw_fields: {
          event_id: eventId,
          description: desc.name,
          raw: trimmed
        }
      };
    }

    return null;
  }

  private static getEventDescription(id?: string): { name: string; type: string; action: string; severity: string } {
    switch (id) {
      case '4624':
        return { name: 'An account was successfully logged on', type: 'windows_logon_success', action: 'SUCCESS', severity: 'LOW' };
      case '4625':
        return { name: 'An account failed to log on', type: 'windows_logon_failure', action: 'FAILURE', severity: 'HIGH' };
      case '4672':
        return { name: 'Special privileges assigned to new logon', type: 'windows_privilege_assigned', action: 'SUCCESS', severity: 'MEDIUM' };
      case '4720':
        return { name: 'A user account was created', type: 'windows_account_created', action: 'SUCCESS', severity: 'MEDIUM' };
      case '4726':
        return { name: 'A user account was deleted', type: 'windows_account_deleted', action: 'SUCCESS', severity: 'HIGH' };
      case '4688':
        return { name: 'A new process has been created', type: 'windows_process_creation', action: 'SUCCESS', severity: 'INFORMATIONAL' };
      case '7045':
        return { name: 'A service was installed in the system', type: 'windows_service_installed', action: 'SUCCESS', severity: 'HIGH' };
      case '1102':
        return { name: 'The audit log was cleared', type: 'windows_audit_log_cleared', action: 'ALERT', severity: 'CRITICAL' };
      default:
        return { name: `Windows Security Event ${id || 'Generic'}`, type: 'windows_event', action: 'INFO', severity: 'INFORMATIONAL' };
    }
  }
}
