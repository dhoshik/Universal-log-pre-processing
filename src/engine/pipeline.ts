/**
 * @license
 * End-to-End Log Processing Pipeline
 * ULPF - SIH26156 NTRO
 */

import { DatabaseRepository } from '../db/repository';
import {
  DetectionResult,
  LogFormat,
  LogSourceType,
  NormalizedLogRecord,
  ProcessingHistoryItem,
  SecurityAlert
} from '../types/ulpf';
import { LogFormatDetector } from './detection';
import { UniversalNormalizer } from './normalizer';
import { UniversalParserOrchestrator } from './parsers';
import { SecurityAnalysisEngine } from './securityAnalysis';

export interface PipelineOptions {
  fileName?: string;
  sourceTypeOverride?: LogSourceType;
  formatOverride?: LogFormat;
  fileSizeBytes?: number;
}

export interface PipelineExecutionResult {
  historyItem: ProcessingHistoryItem;
  detection: DetectionResult;
  normalizedRecords: NormalizedLogRecord[];
  securityAlerts: SecurityAlert[];
  totalRecords: number;
  parsedRecords: number;
  failedRecords: number;
  schemaValidationErrors: Array<{ event_id: string; errors: string[] }>;
}

export class LogProcessingPipeline {
  /**
   * Execute complete end-to-end processing pipeline
   */
  public static async process(
    rawText: string,
    options: PipelineOptions = {}
  ): Promise<PipelineExecutionResult> {
    const fileName = options.fileName || 'manual_log_input.log';
    const fileSizeBytes = options.fileSizeBytes || new Blob([rawText]).size;

    // 1. File Validation
    if (!rawText || rawText.trim().length === 0) {
      throw new Error('File content is empty or invalid. Please supply valid log records.');
    }

    // 2. Format Detection & 3. Source Identification
    let detection: DetectionResult;
    if (options.formatOverride && options.formatOverride !== 'Unknown') {
      detection = {
        detected_format: options.formatOverride,
        detected_source: options.sourceTypeOverride || 'custom',
        confidence: 100,
        reason: 'Manually specified format override by security operator',
        identified_patterns: ['Manual override']
      };
    } else {
      detection = LogFormatDetector.detect(rawText);
      if (options.sourceTypeOverride && options.sourceTypeOverride !== 'unknown') {
        detection.detected_source = options.sourceTypeOverride;
      }
    }

    const repo = DatabaseRepository.getInstance();
    const customParsers = await repo.getParsers();

    // 4. Log Parsing & 5. Field Extraction
    const parseResults = UniversalParserOrchestrator.parse(
      rawText,
      detection.detected_format,
      detection.detected_source,
      customParsers
    );

    // 6. Normalization, 7. Schema Validation & 8. Log Enrichment
    const normalizedRecords: NormalizedLogRecord[] = [];
    const schemaValidationErrors: Array<{ event_id: string; errors: string[] }> = [];

    let successCount = 0;
    let failedCount = 0;

    for (const pr of parseResults) {
      const normalized = UniversalNormalizer.normalize(
        pr.raw,
        pr.parsed,
        pr.source_type,
        pr.format,
        pr.error
      );

      // Schema validation check
      const validation = UniversalNormalizer.validateSchema(normalized);
      if (!validation.valid) {
        schemaValidationErrors.push({
          event_id: normalized.event_id,
          errors: validation.errors
        });
      }

      if (normalized.processing_status === 'failed') {
        failedCount++;
      } else {
        successCount++;
      }

      normalizedRecords.push(normalized);
    }

    // 9. Database Storage
    await repo.insertBatch(normalizedRecords);

    // 10. Multi-Record Security Threat Correlation
    const securityAlerts = SecurityAnalysisEngine.analyze(normalizedRecords);

    const historyItem: ProcessingHistoryItem = {
      id: `HIST-${Date.now().toString(36).toUpperCase()}`,
      file_name: fileName,
      log_source: detection.detected_source,
      log_format: detection.detected_format,
      total_records: normalizedRecords.length,
      parsed_records: successCount,
      failed_records: failedCount,
      upload_time: new Date().toISOString(),
      file_size_bytes: fileSizeBytes,
      status: failedCount === normalizedRecords.length ? 'failed' : 'completed'
    };

    await repo.insertHistory(historyItem);

    return {
      historyItem,
      detection,
      normalizedRecords,
      securityAlerts,
      totalRecords: normalizedRecords.length,
      parsedRecords: successCount,
      failedRecords: failedCount,
      schemaValidationErrors
    };
  }
}
