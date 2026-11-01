/**
 * @license
 * IBM QRadar LEEF (Log Event Extended Format) Parser
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class LeefParser {
  /**
   * Parse a single LEEF log line
   * Format: LEEF:Version|Vendor|Product|Version|EventID|[Delimiter]|Extension
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed.includes('LEEF:')) return null;

    const leefIdx = trimmed.indexOf('LEEF:');
    const leefPart = trimmed.substring(leefIdx);

    const parts = leefPart.split('|');
    if (parts.length < 5) return null;

    const version = parts[0].replace('LEEF:', '');
    const vendor = parts[1];
    const product = parts[2];
    const devVersion = parts[3];
    const eventId = parts[4];
    
    // LEEF 2.0 can specify delimiter as 6th attribute (e.g. x09 or default \t)
    let extensionStr = '';
    let delimiter = '\t';

    if (parts.length === 6) {
      extensionStr = parts[5];
    } else if (parts.length > 6) {
      if (parts[5].length === 1 || parts[5].startsWith('x')) {
        delimiter = parts[5] === 'x09' ? '\t' : parts[5];
        extensionStr = parts.slice(6).join('|');
      } else {
        extensionStr = parts.slice(5).join('|');
      }
    }

    const rawFields: Record<string, any> = {
      leef_version: version,
      vendor,
      product,
      device_version: devVersion,
      event_id: eventId
    };

    // Parse attributes key=value delimited by delimiter or whitespace
    const items = extensionStr.includes(delimiter)
      ? extensionStr.split(delimiter)
      : extensionStr.split(/\t|\s{2,}/);

    for (const item of items) {
      const eqIdx = item.indexOf('=');
      if (eqIdx > 0) {
        const k = item.substring(0, eqIdx).trim();
        const v = item.substring(eqIdx + 1).trim();
        if (k) rawFields[k] = v;
      }
    }

    const sourceIp = rawFields['src'] || rawFields['srcIPv4'] || rawFields['srcIPv6'];
    const destIp = rawFields['dst'] || rawFields['dstIPv4'] || rawFields['dstIPv6'];
    const sourcePort = rawFields['srcPort'] ? parseInt(rawFields['srcPort'], 10) : undefined;
    const destPort = rawFields['dstPort'] ? parseInt(rawFields['dstPort'], 10) : undefined;
    const proto = rawFields['proto'] || rawFields['protocol'];
    const user = rawFields['usrName'] || rawFields['srcUserName'] || rawFields['dstUserName'];
    const action = rawFields['action'] || rawFields['status'];
    const time = rawFields['devTime'] || rawFields['calcdDevTime'];
    const msg = rawFields['msg'] || `${vendor} ${product} ${eventId}`;

    return {
      timestamp: time,
      source_ip: sourceIp,
      source_port: isNaN(sourcePort!) ? undefined : sourcePort,
      destination_ip: destIp,
      destination_port: isNaN(destPort!) ? undefined : destPort,
      protocol: proto,
      username: user,
      event_id: eventId,
      event_type: eventId,
      action: action,
      severity: rawFields['sev'] || rawFields['severity'],
      message: msg,
      raw_fields: rawFields
    };
  }
}
