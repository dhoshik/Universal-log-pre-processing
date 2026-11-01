/**
 * @license
 * Delimited CSV & TSV Log Parser
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class CsvLogParser {
  /**
   * Parse CSV records given headers and row
   */
  public static parseCsv(csvText: string): ParsedRawFields[] {
    const lines = csvText.split('\n').map(l => l.trim()).filter(l => l.length > 0);
    if (lines.length < 2) return [];

    const headers = this.parseCsvLine(lines[0]);
    const results: ParsedRawFields[] = [];

    for (let i = 1; i < lines.length; i++) {
      const values = this.parseCsvLine(lines[i]);
      if (values.length === 0) continue;

      const rowObj: Record<string, string> = {};
      headers.forEach((h, idx) => {
        rowObj[h.trim()] = values[idx] !== undefined ? values[idx].trim() : '';
      });

      results.push(this.mapRowToParsedFields(rowObj));
    }

    return results;
  }

  public static parseCsvLine(line: string): string[] {
    const result: string[] = [];
    let current = '';
    let inQuotes = false;

    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          current += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === ',' && !inQuotes) {
        result.push(current);
        current = '';
      } else {
        current += ch;
      }
    }
    result.push(current);
    return result;
  }

  private static mapRowToParsedFields(row: Record<string, string>): ParsedRawFields {
    const lowerMap: Record<string, string> = {};
    for (const [k, v] of Object.entries(row)) {
      lowerMap[k.toLowerCase()] = v;
    }

    const time = lowerMap['timestamp'] || lowerMap['time'] || lowerMap['datetime'] || lowerMap['date'];
    const srcIp = lowerMap['source_ip'] || lowerMap['src_ip'] || lowerMap['src'] || lowerMap['source'] || lowerMap['client_ip'];
    const dstIp = lowerMap['destination_ip'] || lowerMap['dest_ip'] || lowerMap['dst_ip'] || lowerMap['dst'] || lowerMap['destination'] || lowerMap['server_ip'];
    const srcPort = lowerMap['source_port'] || lowerMap['src_port'] || lowerMap['spt'];
    const dstPort = lowerMap['destination_port'] || lowerMap['dest_port'] || lowerMap['dst_port'] || lowerMap['dpt'] || lowerMap['port'];
    const proto = lowerMap['protocol'] || lowerMap['proto'];
    const user = lowerMap['username'] || lowerMap['user'] || lowerMap['account'];
    const action = lowerMap['action'] || lowerMap['verdict'] || lowerMap['status'] || 'INFO';
    const severity = lowerMap['severity'] || lowerMap['level'] || 'INFORMATIONAL';
    const eventType = lowerMap['event_type'] || lowerMap['type'] || 'csv_record';
    const msg = lowerMap['message'] || lowerMap['msg'] || Object.entries(row).map(([k, v]) => `${k}=${v}`).join(' ');

    return {
      timestamp: time,
      source_ip: srcIp,
      source_port: srcPort ? parseInt(srcPort, 10) : undefined,
      destination_ip: dstIp,
      destination_port: dstPort ? parseInt(dstPort, 10) : undefined,
      protocol: proto,
      username: user,
      action,
      severity,
      event_type: eventType,
      message: msg,
      raw_fields: row
    };
  }
}
