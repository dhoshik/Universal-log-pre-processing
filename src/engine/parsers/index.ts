/**
 * @license
 * Universal Parser Orchestrator
 * ULPF - SIH26156 NTRO
 */

import { LogFormat, LogSourceType, ParsedRawFields, ParserDefinition } from '../../types/ulpf';
import { CefParser } from './cef';
import { LeefParser } from './leef';
import { SyslogParser } from './syslog';
import { NginxApacheParser } from './nginxApache';
import { FirewallParser } from './firewall';
import { LinuxAuthParser } from './linuxAuth';
import { WindowsEventParser } from './windowsEvent';
import { JsonLogParser } from './jsonParser';
import { CsvLogParser } from './csvParser';
import { CustomRegexParser } from './customRegexParser';

export interface ParseLineResult {
  raw: string;
  parsed: ParsedRawFields | null;
  error?: string;
  source_type: LogSourceType;
  format: LogFormat;
}

export class UniversalParserOrchestrator {
  /**
   * Parse a batch of log records with fault tolerance
   */
  public static parse(
    rawText: string,
    detectedFormat: LogFormat,
    sourceType: LogSourceType = 'unknown',
    customParsers: ParserDefinition[] = []
  ): ParseLineResult[] {
    const results: ParseLineResult[] = [];
    const trimmed = rawText.trim();
    if (!trimmed) return results;

    // Check if whole text is JSON array
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      try {
        const arr = JSON.parse(trimmed);
        if (Array.isArray(arr)) {
          for (const item of arr) {
            try {
              const parsed = JsonLogParser.parseObject(item);
              results.push({
                raw: JSON.stringify(item),
                parsed,
                source_type: 'json_app',
                format: 'JSON'
              });
            } catch (err: any) {
              results.push({
                raw: JSON.stringify(item),
                parsed: null,
                error: err.message || 'JSON object parsing failed',
                source_type: 'json_app',
                format: 'JSON'
              });
            }
          }
          return results;
        }
      } catch {
        // Not a JSON array, proceed with line by line
      }
    }

    // Check if CSV format
    if (detectedFormat === 'CSV') {
      try {
        const lines = rawText.split('\n').map(l => l.trim()).filter(l => l.length > 0);
        const csvResults = CsvLogParser.parseCsv(rawText);
        // lines[0] was header, lines[1...] correspond to csvResults
        csvResults.forEach((parsed, idx) => {
          results.push({
            raw: lines[idx + 1] || 'CSV row',
            parsed,
            source_type: 'csv_firewall',
            format: 'CSV'
          });
        });
        return results;
      } catch (err: any) {
        // Fall back to line by line
      }
    }

    // Line-by-line parsing
    const lines = rawText.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;

      let parsed: ParsedRawFields | null = null;
      let error: string | undefined;
      let lineFormat = detectedFormat;
      let lineSource = sourceType;

      try {
        // 1. Check user-defined custom parsers first if enabled
        const activeCustom = customParsers.find(p => p.enabled && p.is_custom && (p.format === detectedFormat || p.source_type === sourceType));
        if (activeCustom) {
          parsed = CustomRegexParser.parseWithDefinition(line, activeCustom);
          if (parsed) {
            lineFormat = activeCustom.format;
            lineSource = activeCustom.source_type;
          }
        }

        // 2. Format specific parsers
        if (!parsed) {
          switch (detectedFormat) {
            case 'CEF':
              parsed = CefParser.parseLine(line);
              lineSource = 'cef';
              break;
            case 'LEEF':
              parsed = LeefParser.parseLine(line);
              lineSource = 'leef';
              break;
            case 'Combined_Log_Format':
            case 'Common_Log_Format':
              parsed = NginxApacheParser.parseLine(line);
              lineSource = /nginx/i.test(line) ? 'nginx_access' : 'apache_access';
              break;
            case 'Firewall_ASA':
              parsed = FirewallParser.parseLine(line);
              lineSource = 'firewall';
              break;
            case 'Linux_Auth':
              parsed = LinuxAuthParser.parseLine(line);
              lineSource = 'linux_auth';
              break;
            case 'Windows_Event':
              parsed = WindowsEventParser.parseLine(line);
              lineSource = 'windows_event';
              break;
            case 'Syslog_RFC5424':
            case 'Syslog_RFC3164':
              parsed = SyslogParser.parseLine(line);
              lineSource = 'syslog';
              break;
            case 'JSON':
            case 'JSONL':
              parsed = JsonLogParser.parseLine(line);
              lineSource = 'json_app';
              break;
            default:
              // Heuristic cascade fallback
              parsed =
                CefParser.parseLine(line) ||
                LeefParser.parseLine(line) ||
                FirewallParser.parseLine(line) ||
                LinuxAuthParser.parseLine(line) ||
                NginxApacheParser.parseLine(line) ||
                WindowsEventParser.parseLine(line) ||
                JsonLogParser.parseLine(line) ||
                SyslogParser.parseLine(line);
              break;
          }
        }

        if (!parsed) {
          error = 'Record does not match expected structure for ' + detectedFormat;
        }
      } catch (err: any) {
        error = err.message || 'Parsing error encountered';
      }

      results.push({
        raw: line,
        parsed,
        error,
        source_type: lineSource,
        format: lineFormat
      });
    }

    return results;
  }
}
