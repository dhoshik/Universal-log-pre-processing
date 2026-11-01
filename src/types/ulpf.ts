/**
 * @license
 * Universal Log Pre-processing Framework (ULPF)
 * SIH26156 - National Technical Research Organisation (NTRO)
 */

export type SeverityLevel = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type EventCategory = 'network' | 'authentication' | 'access' | 'system' | 'security' | 'audit' | 'unknown';
export type EventAction = 'ALLOW' | 'DENY' | 'BLOCK' | 'DROP' | 'SUCCESS' | 'FAILURE' | 'DETECT' | 'ALERT' | 'INFO' | 'UNKNOWN';
export type LogSourceType = 
  | 'firewall'
  | 'linux_auth'
  | 'windows_event'
  | 'apache_access'
  | 'nginx_access'
  | 'syslog'
  | 'cef'
  | 'leef'
  | 'json_app'
  | 'csv_firewall'
  | 'custom'
  | 'unknown';

export type LogFormat = 
  | 'CEF'
  | 'LEEF'
  | 'Syslog_RFC3164'
  | 'Syslog_RFC5424'
  | 'JSON'
  | 'JSONL'
  | 'CSV'
  | 'XML'
  | 'Combined_Log_Format'
  | 'Common_Log_Format'
  | 'Linux_Auth'
  | 'Windows_Event'
  | 'Firewall_ASA'
  | 'Custom_Regex'
  | 'Unknown';

/**
 * Universal Unified Normalized Security Event Schema (ULPF Standard)
 */
export interface NormalizedLogRecord {
  event_id: string; // e.g. ULPF-2026-00001
  timestamp: string; // ISO 8601 UTC e.g. "2026-11-01T10:30:00.000Z"
  source: {
    type: LogSourceType;
    ip: string | null;
    port: number | null;
    hostname?: string | null;
  };
  destination: {
    ip: string | null;
    port: number | null;
    hostname?: string | null;
  };
  network: {
    protocol: string | null; // TCP, UDP, ICMP, etc.
    bytes_in?: number | null;
    bytes_out?: number | null;
    packets?: number | null;
  };
  event: {
    category: EventCategory;
    type: string; // e.g. "connection", "login", "http_request", "process"
    action: EventAction;
    severity: SeverityLevel;
    signature_id?: string | null;
  };
  user: {
    name: string | null;
    domain?: string | null;
    id?: string | null;
  };
  http?: {
    method?: string | null;
    status_code?: number | null;
    url?: string | null;
    user_agent?: string | null;
    path?: string | null;
  };
  message: string;
  raw_log: string;
  processing_status: 'success' | 'partial' | 'failed';
  parsing_error?: string | null;
  format_detected: LogFormat;
  enrichment: LogEnrichmentData;
  additional_fields: Record<string, any>;
}

export interface LogEnrichmentData {
  source_ip_type: 'private' | 'public' | 'loopback' | 'multicast' | 'invalid' | 'unknown';
  destination_ip_type: 'private' | 'public' | 'loopback' | 'multicast' | 'invalid' | 'unknown';
  is_suspicious: boolean;
  suspicious_reasons: string[];
  threat_indicator?: string | null;
  standardized_severity: SeverityLevel;
  extracted_fields_count: number;
  enriched_fields_count: number;
}

export interface DetectionResult {
  detected_format: LogFormat;
  detected_source: LogSourceType;
  confidence: number; // 0 to 100
  reason: string;
  identified_patterns: string[];
  timestamp_format?: string;
}

export interface ParsedRawFields {
  timestamp?: string;
  source_ip?: string;
  source_port?: number;
  destination_ip?: string;
  destination_port?: number;
  protocol?: string;
  hostname?: string;
  username?: string;
  event_id?: string;
  event_type?: string;
  action?: string;
  severity?: string;
  http_method?: string;
  http_status?: number;
  url?: string;
  user_agent?: string;
  message?: string;
  app_name?: string;
  raw_fields: Record<string, any>;
}

export interface ParserDefinition {
  id: string;
  name: string;
  description: string;
  source_type: LogSourceType;
  format: LogFormat;
  enabled: boolean;
  is_custom: boolean;
  regex_pattern?: string;
  field_mappings: Record<string, string>; // e.g. { "src_ip": "source_ip", "dst": "destination_ip" }
  timestamp_format?: string;
  delimiter?: string;
  created_at: string;
}

export interface ProcessingHistoryItem {
  id: string;
  file_name: string;
  log_source: LogSourceType;
  log_format: LogFormat;
  total_records: number;
  parsed_records: number;
  failed_records: number;
  upload_time: string;
  file_size_bytes: number;
  status: 'completed' | 'processing' | 'failed';
}

export interface SOCStats {
  total_logs_received: number;
  total_logs_processed: number;
  successfully_parsed: number;
  failed_parsing: number;
  supported_log_formats: number;
  total_detected_events: number;
  severity_distribution: Record<SeverityLevel, number>;
  source_type_distribution: Record<string, number>;
  top_source_ips: Array<{ ip: string; count: number; ip_type: string }>;
  top_destination_ips: Array<{ ip: string; count: number; ip_type: string }>;
  traffic_verdict: {
    allowed: number;
    blocked: number;
    other: number;
  };
  failed_auth_count: number;
  suspicious_event_count: number;
  parsing_success_rate_percent: number;
  hourly_timeline: Array<{ hour: string; count: number; failed: number }>;
}

export interface FilterParams {
  search?: string;
  source_type?: string;
  severity?: string;
  action?: string;
  category?: string;
  start_date?: string;
  end_date?: string;
  page?: number;
  page_size?: number;
  sort_by?: keyof NormalizedLogRecord | 'timestamp';
  sort_order?: 'asc' | 'desc';
}

export interface SecurityAlert {
  id: string;
  rule_id: string;
  rule_name: string;
  description: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  category: 'brute_force' | 'suspicious_ip' | 'unauthorized_access' | 'firewall_blocked' | 'unusual_login' | 'exploit_attempt';
  matched_event_ids: string[];
  source_ip?: string | null;
  destination_ip?: string | null;
  username?: string | null;
  timestamp: string;
  raw_evidence: string[];
  mitigation: string;
}

export interface ProcessingSummary {
  project_id: string;
  framework_name: string;
  organization: string;
  generated_at: string;
  total_records: number;
  successfully_parsed: number;
  failed_records: number;
  success_rate: string;
  detected_formats: Array<{ format: LogFormat; source: LogSourceType; count: number }>;
  security_alerts_summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
  top_threat_sources: Array<{ ip: string; count: number; alert_types: string[] }>;
  schema_compliance: string;
}
