/**
 * @license
 * Configurable Custom Regex & Delimited Parser
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields, ParserDefinition } from '../../types/ulpf';

export class CustomRegexParser {
  /**
   * Parse a log line with a user-configured ParserDefinition
   */
  public static parseWithDefinition(line: string, definition: ParserDefinition): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed) return null;

    if (definition.regex_pattern) {
      try {
        const regex = new RegExp(definition.regex_pattern);
        const match = trimmed.match(regex);
        if (!match) return null;

        const rawFields: Record<string, any> = {};

        // If named capture groups exist
        if (match.groups) {
          Object.assign(rawFields, match.groups);
        } else {
          // Positional captures
          for (let i = 1; i < match.length; i++) {
            rawFields[`group_${i}`] = match[i];
          }
        }

        // Apply field mappings: e.g. { "client_host": "source_ip", "user_ident": "username" }
        const mappedFields: Record<string, any> = {};
        for (const [extractedKey, targetKey] of Object.entries(definition.field_mappings || {})) {
          if (rawFields[extractedKey] !== undefined) {
            mappedFields[targetKey] = rawFields[extractedKey];
          }
        }

        const srcPort = mappedFields['source_port'] ? parseInt(String(mappedFields['source_port']), 10) : undefined;
        const dstPort = mappedFields['destination_port'] ? parseInt(String(mappedFields['destination_port']), 10) : undefined;

        return {
          timestamp: mappedFields['timestamp'] || rawFields['timestamp'],
          source_ip: mappedFields['source_ip'] || rawFields['source_ip'],
          source_port: isNaN(srcPort!) ? undefined : srcPort,
          destination_ip: mappedFields['destination_ip'] || rawFields['destination_ip'],
          destination_port: isNaN(dstPort!) ? undefined : dstPort,
          protocol: mappedFields['protocol'] || rawFields['protocol'] || 'TCP',
          username: mappedFields['username'] || rawFields['username'],
          event_type: mappedFields['event_type'] || definition.name,
          action: mappedFields['action'] || 'INFO',
          severity: mappedFields['severity'] || 'INFORMATIONAL',
          message: mappedFields['message'] || trimmed,
          raw_fields: { ...rawFields, ...mappedFields }
        };
      } catch (err: any) {
        throw new Error(`Invalid regex pattern in parser "${definition.name}": ${err.message}`);
      }
    }

    return null;
  }
}
