/**
 * @license
 * Universal Log Normalization Engine
 * ULPF - SIH26156 NTRO
 * 
 * Converts logs from heterogeneous formats (CEF, LEEF, Syslog, Web, Firewall,
 * Windows, Linux, JSON, CSV) into a unified, validated security schema.
 */

import {
  EventAction,
  EventCategory,
  LogFormat,
  LogSourceType,
  NormalizedLogRecord,
  ParsedRawFields
} from '../types/ulpf';
import { LogEnricher } from './enrichment';

export class UniversalNormalizer {
  private static sequenceCounter = 1;

  /**
   * Reset or seed the sequence counter
   */
  public static setSequence(val: number) {
    this.sequenceCounter = val;
  }

  /**
   * Convert arbitrary parsed fields + raw log into Unified Normalized Security Schema
   */
  public static normalize(
    rawLog: string,
    parsed: ParsedRawFields | null,
    sourceType: LogSourceType,
    format: LogFormat,
    error?: string
  ): NormalizedLogRecord {
    const seqStr = String(this.sequenceCounter++).padStart(5, '0');
    const eventId = `ULPF-2026-${seqStr}`;

    // Standardize Timestamp to ISO 8601 UTC
    const normalizedTimestamp = this.standardizeTimestamp(parsed?.timestamp);

    // Standardize IP & Port
    const srcIp = this.cleanIp(parsed?.source_ip);
    const dstIp = this.cleanIp(parsed?.destination_ip);
    const srcPort = this.cleanPort(parsed?.source_port);
    const dstPort = this.cleanPort(parsed?.destination_port);

    // Standardize Category & Action
    const category = this.categorizeEvent(sourceType, parsed?.event_type, parsed?.protocol, parsed?.http_method);
    const action = this.standardizeAction(parsed?.action);

    // Run Enrichment
    const enrichment = LogEnricher.enrich(parsed, rawLog);

    // Processing status
    let processingStatus: 'success' | 'partial' | 'failed' = 'success';
    if (error || !parsed) {
      processingStatus = 'failed';
    } else if (!srcIp && !dstIp && !parsed.username && !parsed.event_id) {
      processingStatus = 'partial';
    }

    // HTTP object if available
    const httpData = (parsed?.http_method || parsed?.http_status !== undefined || parsed?.url) ? {
      method: parsed.http_method || null,
      status_code: parsed.http_status ?? null,
      url: parsed.url || null,
      user_agent: parsed.user_agent || null,
      path: parsed.url ? parsed.url.split('?')[0] : null
    } : undefined;

    const record: NormalizedLogRecord = {
      event_id: eventId,
      timestamp: normalizedTimestamp,
      source: {
        type: sourceType,
        ip: srcIp,
        port: srcPort,
        hostname: parsed?.hostname || null
      },
      destination: {
        ip: dstIp,
        port: dstPort,
        hostname: null
      },
      network: {
        protocol: parsed?.protocol ? parsed.protocol.toUpperCase() : null,
        bytes_in: parsed?.raw_fields?.bytes_in ? parseInt(parsed.raw_fields.bytes_in, 10) : null,
        bytes_out: parsed?.raw_fields?.bytes_out ? parseInt(parsed.raw_fields.bytes_out, 10) : null
      },
      event: {
        category,
        type: parsed?.event_type || 'unclassified_event',
        action,
        severity: enrichment.standardized_severity,
        signature_id: parsed?.event_id || null
      },
      user: {
        name: parsed?.username || null,
        domain: parsed?.raw_fields?.domain || null,
        id: parsed?.raw_fields?.user_id || null
      },
      http: httpData,
      message: parsed?.message || (error ? `Parsing failed: ${error}` : rawLog.trim()),
      raw_log: rawLog,
      processing_status: processingStatus,
      parsing_error: error || null,
      format_detected: format,
      enrichment,
      additional_fields: parsed?.raw_fields || {}
    };

    return record;
  }

  /**
   * Validate a normalized log record against schema invariants
   */
  public static validateSchema(record: NormalizedLogRecord): { valid: boolean; errors: string[] } {
    const errors: string[] = [];

    if (!record.event_id || !record.event_id.startsWith('ULPF-')) {
      errors.push("Missing or invalid 'event_id' format (must start with ULPF-)");
    }

    if (!record.timestamp || isNaN(Date.parse(record.timestamp))) {
      errors.push("Invalid 'timestamp' (must be valid ISO 8601 UTC string)");
    }

    if (!record.source || typeof record.source !== 'object') {
      errors.push("Missing 'source' object structure");
    }

    if (!record.destination || typeof record.destination !== 'object') {
      errors.push("Missing 'destination' object structure");
    }

    if (!record.event || !record.event.severity || !record.event.action) {
      errors.push("Missing required 'event.severity' or 'event.action' attributes");
    }

    if (record.raw_log === undefined || record.raw_log === null) {
      errors.push("Raw log must be preserved in 'raw_log' field");
    }

    return {
      valid: errors.length === 0,
      errors
    };
  }

  /**
   * Convert various timestamp representations to ISO 8601 UTC string
   */
  public static standardizeTimestamp(rawTime?: string): string {
    const now = new Date();
    if (!rawTime || rawTime.trim() === '') {
      return now.toISOString();
    }

    const trimmed = rawTime.trim();

    // 1. Direct ISO parse
    const parsedDate = new Date(trimmed);
    if (!isNaN(parsedDate.getTime()) && parsedDate.getFullYear() > 1999) {
      return parsedDate.toISOString();
    }

    // 2. Epoch seconds or milliseconds
    if (/^\d{10,13}$/.test(trimmed)) {
      const epoch = parseInt(trimmed, 10);
      const ms = epoch < 10000000000 ? epoch * 1000 : epoch;
      return new Date(ms).toISOString();
    }

    // 3. Syslog BSD style: "Nov  1 04:22:19" or "Oct 10 13:55:36"
    const bsdMatch = trimmed.match(/^([A-Za-z]{3})\s+(\d+|\s\d)\s+(\d{2}):(\d{2}):(\d{2})/);
    if (bsdMatch) {
      const monthNames: Record<string, number> = {
        Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
        Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11
      };
      const month = monthNames[bsdMatch[1]] ?? now.getMonth();
      const day = parseInt(bsdMatch[2].trim(), 10);
      const hours = parseInt(bsdMatch[3], 10);
      const mins = parseInt(bsdMatch[4], 10);
      const secs = parseInt(bsdMatch[5], 10);

      const d = new Date(Date.UTC(now.getUTCFullYear(), month, day, hours, mins, secs));
      return d.toISOString();
    }

    return now.toISOString();
  }

  private static cleanIp(ip?: string): string | null {
    if (!ip) return null;
    const trimmed = ip.trim();
    if (trimmed === '' || trimmed === '-' || trimmed === 'null' || trimmed === 'undefined') return null;
    // Extract IPv4 if wrapped in brackets or interface names
    const m = trimmed.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    return m ? m[0] : trimmed;
  }

  private static cleanPort(port?: number): number | null {
    if (port === undefined || port === null || isNaN(port)) return null;
    if (port < 0 || port > 65535) return null;
    return port;
  }

  private static categorizeEvent(
    sourceType: LogSourceType,
    eventType?: string,
    proto?: string,
    httpMethod?: string
  ): EventCategory {
    const combined = `${sourceType} ${eventType || ''} ${proto || ''}`.toLowerCase();

    if (httpMethod || combined.includes('nginx') || combined.includes('apache') || combined.includes('http')) {
      return 'access';
    }
    if (combined.includes('auth') || combined.includes('login') || combined.includes('ssh') || combined.includes('pam') || combined.includes('logon')) {
      return 'authentication';
    }
    if (combined.includes('firewall') || combined.includes('traffic') || combined.includes('tcp') || combined.includes('udp') || combined.includes('asa')) {
      return 'network';
    }
    if (combined.includes('security') || combined.includes('attack') || combined.includes('threat') || combined.includes('sqli') || combined.includes('deny')) {
      return 'security';
    }
    if (combined.includes('audit') || combined.includes('sudo') || combined.includes('privilege')) {
      return 'audit';
    }
    if (combined.includes('syslog') || combined.includes('daemon') || combined.includes('systemd') || combined.includes('cron')) {
      return 'system';
    }
    return 'network';
  }

  private static standardizeAction(rawAction?: string): EventAction {
    if (!rawAction) return 'INFO';
    const a = rawAction.toUpperCase().trim();

    if (a.includes('ALLOW') || a.includes('PERMIT') || a.includes('PASS') || a.includes('ACCEPT')) return 'ALLOW';
    if (a.includes('DENY') || a.includes('REJECT')) return 'DENY';
    if (a.includes('BLOCK')) return 'BLOCK';
    if (a.includes('DROP')) return 'DROP';
    if (a.includes('SUCCESS') || a.includes('OK') || a === '200') return 'SUCCESS';
    if (a.includes('FAIL') || a.includes('ERROR')) return 'FAILURE';
    if (a.includes('ALERT') || a.includes('DETECT')) return 'ALERT';
    return 'INFO';
  }
}
