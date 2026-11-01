/**
 * @license
 * Enterprise Network Firewall Log Parser (Cisco ASA, Palo Alto, Fortinet)
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class FirewallParser {
  /**
   * Parse Cisco ASA, Palo Alto or Generic Firewall log entries
   * e.g. %ASA-4-106023: Deny tcp src outside:198.51.100.23/49152 dst inside:192.168.1.100/443 by access-group "OUTSIDE-IN"
   * e.g. %ASA-6-302013: Built inbound TCP connection 987654 for outside:203.0.113.15/51234 (203.0.113.15/51234) to inside:10.0.0.5/80 (10.0.0.5/80)
   * e.g. %ASA-6-302014: Teardown TCP connection 987654 for outside:203.0.113.15/51234 to inside:10.0.0.5/80 duration 0:00:15 bytes 1234 TCP Reset
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed) return null;

    // Check Cisco ASA signature: %ASA-level-tag: message
    const asaMatch = trimmed.match(/(?:<(\d+)>)?(?:([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+)?(?:\S+\s+)?%(?:ASA|FTD|PIX)-(\d)-(\d+):\s*(.*)$/);
    if (asaMatch) {
      const timestamp = asaMatch[2];
      const severityNum = parseInt(asaMatch[3], 10);
      const eventCode = asaMatch[4];
      const msg = asaMatch[5];

      const severityMap: Record<number, string> = {
        1: 'ALERT',
        2: 'CRITICAL',
        3: 'ERROR',
        4: 'WARNING',
        5: 'NOTICE',
        6: 'INFORMATIONAL',
        7: 'DEBUG'
      };
      const severity = severityMap[severityNum] || 'INFORMATIONAL';

      let action = 'INFO';
      if (/deny|drop|reject|blocked/i.test(msg)) {
        action = 'DENY';
      } else if (/built|permitted|allow|accept/i.test(msg)) {
        action = 'ALLOW';
      } else if (/teardown|close/i.test(msg)) {
        action = 'INFO';
      }

      // Extract IP and Ports: e.g. "src outside:198.51.100.23/49152 dst inside:192.168.1.100/443"
      let srcIp: string | undefined;
      let srcPort: number | undefined;
      let dstIp: string | undefined;
      let dstPort: number | undefined;
      let protocol: string | undefined;

      const protoMatch = msg.match(/\b(TCP|UDP|ICMP|GRE|ESP|IP)\b/i);
      if (protoMatch) protocol = protoMatch[1].toUpperCase();

      // Format 1: src interface:ip/port dst interface:ip/port
      const srcDstMatch = msg.match(/(?:src|for)\s+(?:[a-zA-Z0-9_\-]+:)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\/|:)(\d+).*(?:dst|to)\s+(?:[a-zA-Z0-9_\-]+:)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\/|:)(\d+)/i);
      if (srcDstMatch) {
        srcIp = srcDstMatch[1];
        srcPort = parseInt(srcDstMatch[2], 10);
        dstIp = srcDstMatch[3];
        dstPort = parseInt(srcDstMatch[4], 10);
      } else {
        // Fallback: search any IPs and ports
        const ips = msg.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
        if (ips.length >= 2) {
          srcIp = ips[0];
          dstIp = ips[1];
        } else if (ips.length === 1) {
          srcIp = ips[0];
        }
      }

      return {
        timestamp,
        source_ip: srcIp,
        source_port: isNaN(srcPort!) ? undefined : srcPort,
        destination_ip: dstIp,
        destination_port: isNaN(dstPort!) ? undefined : dstPort,
        protocol: protocol || 'IP',
        event_id: `ASA-${eventCode}`,
        event_type: 'firewall_connection',
        action,
        severity,
        message: msg,
        raw_fields: {
          vendor: 'Cisco',
          product: 'ASA',
          event_code: eventCode,
          severity_level: severityNum,
          message_detail: msg
        }
      };
    }

    // Generic firewall line (e.g. "ACTION=ALLOW PROTO=TCP SRC=10.0.0.1 DST=10.0.0.2 SPT=1234 DPT=80")
    if (/(ACTION|SRC|DST|PROTO|SPT|DPT)=/i.test(trimmed)) {
      const raw: Record<string, any> = {};
      const pairs = trimmed.match(/([a-zA-Z0-9_]+)=([^\s]+)/g) || [];
      for (const p of pairs) {
        const [k, v] = p.split('=');
        if (k && v) raw[k.toUpperCase()] = v;
      }

      const src = raw['SRC'] || raw['SOURCE'] || raw['SRC_IP'];
      const dst = raw['DST'] || raw['DEST'] || raw['DST_IP'];
      const spt = raw['SPT'] || raw['SRC_PORT'] ? parseInt(raw['SPT'] || raw['SRC_PORT'], 10) : undefined;
      const dpt = raw['DPT'] || raw['DST_PORT'] ? parseInt(raw['DPT'] || raw['DST_PORT'], 10) : undefined;
      const proto = raw['PROTO'] || raw['PROTOCOL'];
      const act = raw['ACTION'] || raw['ACT'] || 'INFO';

      return {
        source_ip: src,
        source_port: isNaN(spt!) ? undefined : spt,
        destination_ip: dst,
        destination_port: isNaN(dpt!) ? undefined : dpt,
        protocol: proto,
        action: act.toUpperCase(),
        severity: /drop|deny|block/i.test(act) ? 'HIGH' : 'INFORMATIONAL',
        event_type: 'firewall_rule',
        message: `Firewall ${act} ${proto || 'traffic'} from ${src || 'any'}:${spt || '*'} to ${dst || 'any'}:${dpt || '*'}`,
        raw_fields: raw
      };
    }

    return null;
  }
}
