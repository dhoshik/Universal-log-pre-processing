/**
 * @license
 * Structured JSON & NDJSON Log Parser
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class JsonLogParser {
  /**
   * Parse a JSON log line or object
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed) return null;

    try {
      const obj = JSON.parse(trimmed);
      return this.parseObject(obj);
    } catch {
      return null;
    }
  }

  public static parseObject(obj: Record<string, any>): ParsedRawFields {
    // Look for common timestamp keys
    const timeKeys = ['@timestamp', 'timestamp', 'time', 'datetime', 'date', 'created_at', 'event_time'];
    let timestamp: string | undefined;
    for (const k of timeKeys) {
      if (obj[k]) {
        timestamp = String(obj[k]);
        break;
      }
    }

    // Look for IP keys
    const srcIpKeys = ['src_ip', 'source_ip', 'src', 'client_ip', 'clientip', 'ip', 'sourceAddress', 'remote_addr'];
    let srcIp: string | undefined;
    for (const k of srcIpKeys) {
      if (obj[k]) {
        srcIp = String(obj[k]);
        break;
      }
    }

    const dstIpKeys = ['dst_ip', 'dest_ip', 'destination_ip', 'dst', 'server_ip', 'destinationAddress'];
    let dstIp: string | undefined;
    for (const k of dstIpKeys) {
      if (obj[k]) {
        dstIp = String(obj[k]);
        break;
      }
    }

    // Look for ports
    const srcPortKeys = ['src_port', 'source_port', 'spt', 'client_port'];
    let srcPort: number | undefined;
    for (const k of srcPortKeys) {
      if (obj[k] !== undefined) {
        const p = parseInt(String(obj[k]), 10);
        if (!isNaN(p)) { srcPort = p; break; }
      }
    }

    const dstPortKeys = ['dst_port', 'dest_port', 'destination_port', 'dpt', 'server_port', 'port'];
    let dstPort: number | undefined;
    for (const k of dstPortKeys) {
      if (obj[k] !== undefined) {
        const p = parseInt(String(obj[k]), 10);
        if (!isNaN(p)) { dstPort = p; break; }
      }
    }

    // Look for protocol
    const proto = obj['proto'] || obj['protocol'] || obj['network_protocol'];

    // Look for user
    const userKeys = ['username', 'user', 'userName', 'account', 'actor', 'user_id'];
    let username: string | undefined;
    for (const k of userKeys) {
      if (obj[k]) {
        username = String(obj[k]);
        break;
      }
    }

    // Look for event type / action / severity
    const eventType = obj['event_type'] || obj['type'] || obj['action_type'] || obj['name'] || obj['event'] || 'json_event';
    const action = obj['action'] || obj['status'] || obj['verdict'] || 'INFO';
    const severity = obj['severity'] || obj['level'] || obj['log_level'] || 'INFORMATIONAL';
    const message = obj['message'] || obj['msg'] || obj['log'] || JSON.stringify(obj);

    // Look for HTTP attributes
    const httpMethod = obj['method'] || obj['http_method'];
    const httpStatus = obj['status_code'] || obj['http_status'] ? parseInt(String(obj['status_code'] || obj['http_status']), 10) : undefined;
    const url = obj['url'] || obj['uri'] || obj['path'];

    return {
      timestamp,
      source_ip: srcIp,
      source_port: srcPort,
      destination_ip: dstIp,
      destination_port: dstPort,
      protocol: proto ? String(proto) : undefined,
      username,
      event_type: String(eventType),
      action: String(action),
      severity: String(severity),
      http_method: httpMethod ? String(httpMethod) : undefined,
      http_status: httpStatus,
      url: url ? String(url) : undefined,
      message: String(message),
      raw_fields: obj
    };
  }
}
