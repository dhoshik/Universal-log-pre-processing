/**
 * @license
 * ArcSight CEF (Common Event Format) Parser
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class CefParser {
  /**
   * Parse a single CEF log line
   * Format: CEF:Version|Device Vendor|Device Product|Device Version|SignatureID|Name|Severity|Extension
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed.includes('CEF:')) return null;

    const cefIdx = trimmed.indexOf('CEF:');
    const cefPart = trimmed.substring(cefIdx);

    // Split up to 7 pipe characters for header; remainder is extension
    const parts: string[] = [];
    let current = '';
    let escaped = false;
    let pipeCount = 0;

    for (let i = 4; i < cefPart.length; i++) {
      const ch = cefPart[i];
      if (escaped) {
        current += ch;
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '|' && pipeCount < 7) {
        parts.push(current);
        current = '';
        pipeCount++;
      } else {
        current += ch;
      }
    }
    parts.push(current); // Extension is the 8th part

    if (parts.length < 7) {
      return null;
    }

    const version = parts[0];
    const deviceVendor = parts[1];
    const deviceProduct = parts[2];
    const deviceVersion = parts[3];
    const signatureId = parts[4];
    const name = parts[5];
    const severity = parts[6];
    const extensionStr = parts[7] || '';

    // Parse extension key-value pairs (key=value where value may have spaces until next key=)
    const rawFields: Record<string, any> = {
      cef_version: version,
      device_vendor: deviceVendor,
      device_product: deviceProduct,
      device_version: deviceVersion,
      signature_id: signatureId,
      cef_name: name,
      cef_severity: severity
    };

    // Standard CEF extension regex: word=something up to next word= or end
    const extRegex = /([a-zA-Z0-9_-]+)=((?:\\=|[^=])+?)(?=(?:\s+[a-zA-Z0-9_-]+=|$))/g;
    let match: RegExpExecArray | null;
    while ((match = extRegex.exec(extensionStr)) !== null) {
      const key = match[1].trim();
      const val = match[2].trim().replace(/\\=/g, '=').replace(/\\\\/g, '\\');
      rawFields[key] = val;
    }

    const sourceIp = rawFields['src'] || rawFields['sourceAddress'] || rawFields['shost'];
    const destIp = rawFields['dst'] || rawFields['destinationAddress'] || rawFields['dhost'];
    const sourcePort = rawFields['spt'] || rawFields['sourcePort'] ? parseInt(rawFields['spt'] || rawFields['sourcePort'], 10) : undefined;
    const destPort = rawFields['dpt'] || rawFields['destinationPort'] ? parseInt(rawFields['dpt'] || rawFields['destinationPort'], 10) : undefined;
    const proto = rawFields['proto'] || rawFields['transportProtocol'] || rawFields['app'];
    const user = rawFields['suser'] || rawFields['duser'] || rawFields['sourceUserName'] || rawFields['destinationUserName'] || rawFields['suid'];
    const action = rawFields['act'] || rawFields['deviceAction'] || rawFields['action'];
    const time = rawFields['rt'] || rawFields['deviceReceiptTime'] || rawFields['end'] || rawFields['start'];
    const msg = rawFields['msg'] || name || 'CEF Event';

    return {
      timestamp: time,
      source_ip: sourceIp,
      source_port: isNaN(sourcePort!) ? undefined : sourcePort,
      destination_ip: destIp,
      destination_port: isNaN(destPort!) ? undefined : destPort,
      protocol: proto,
      username: user,
      event_id: signatureId,
      event_type: name,
      action: action,
      severity: severity,
      message: msg,
      raw_fields: rawFields
    };
  }
}
