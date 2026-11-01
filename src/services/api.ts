/**
 * @license
 * Frontend API Client with Embedded Engine Fallback
 * ULPF - SIH26156 NTRO
 */

import { DatabaseRepository } from '../db/repository';
import { LogFormatDetector } from '../engine/detection';
import { UniversalNormalizer } from '../engine/normalizer';
import { CustomRegexParser } from '../engine/parsers/customRegexParser';
import { LogProcessingPipeline, PipelineExecutionResult, PipelineOptions } from '../engine/pipeline';
import { SAMPLE_DATASETS, SampleDataset } from '../engine/samples';
import { SecurityAnalysisEngine } from '../engine/securityAnalysis';
import {
  DetectionResult,
  FilterParams,
  NormalizedLogRecord,
  ParserDefinition,
  ProcessingHistoryItem,
  SOCStats,
  SecurityAlert
} from '../types/ulpf';

export const ULPF_API = {
  /**
   * Health check
   */
  async checkHealth(): Promise<boolean> {
    try {
      const res = await fetch('/api/health');
      return res.ok;
    } catch {
      return false;
    }
  },

  /**
   * Upload and process logs
   */
  async uploadLogs(rawText: string, options: PipelineOptions = {}): Promise<PipelineExecutionResult> {
    try {
      const res = await fetch('/api/upload', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rawText,
          fileName: options.fileName,
          formatOverride: options.formatOverride,
          sourceTypeOverride: options.sourceTypeOverride,
          fileSizeBytes: options.fileSizeBytes
        })
      });
      if (res.ok) {
        const json = await res.json();
        return json.data;
      }
    } catch {
      // Fallback to client-side pipeline
    }
    return await LogProcessingPipeline.process(rawText, options);
  },

  /**
   * Automatic format detection
   */
  async detectFormat(rawText: string): Promise<DetectionResult> {
    try {
      const res = await fetch('/api/detect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawText })
      });
      if (res.ok) {
        const json = await res.json();
        return json.detection;
      }
    } catch {
      // Fallback
    }
    return LogFormatDetector.detect(rawText);
  },

  /**
   * Test parser in sandbox
   */
  async testParser(rawText: string, parserDefinition: ParserDefinition): Promise<any> {
    try {
      const res = await fetch('/api/parse-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawText, parserDefinition })
      });
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // Fallback
    }

    const sampleLines = rawText.split('\n').map(l => l.trim()).filter(l => l.length > 0);
    const testResults: any[] = [];
    for (const line of sampleLines.slice(0, 10)) {
      try {
        const parsed = CustomRegexParser.parseWithDefinition(line, parserDefinition);
        if (parsed) {
          const normalized = UniversalNormalizer.normalize(
            line,
            parsed,
            parserDefinition.source_type,
            parserDefinition.format
          );
          testResults.push({ raw: line, success: true, extracted: parsed, normalized });
        } else {
          testResults.push({ raw: line, success: false, error: 'Regex did not match' });
        }
      } catch (err: any) {
        testResults.push({ raw: line, success: false, error: err.message });
      }
    }

    return {
      success: true,
      tested_count: testResults.length,
      matched_count: testResults.filter(r => r.success).length,
      results: testResults
    };
  },

  /**
   * Get processed logs
   */
  async getLogs(filter: FilterParams): Promise<{
    records: NormalizedLogRecord[];
    total: number;
    page: number;
    pageSize: number;
    totalPages: number;
  }> {
    try {
      const params = new URLSearchParams();
      if (filter.search) params.append('search', filter.search);
      if (filter.source_type) params.append('source_type', filter.source_type);
      if (filter.severity) params.append('severity', filter.severity);
      if (filter.action) params.append('action', filter.action);
      if (filter.category) params.append('category', filter.category);
      if (filter.start_date) params.append('start_date', filter.start_date);
      if (filter.end_date) params.append('end_date', filter.end_date);
      if (filter.page) params.append('page', String(filter.page));
      if (filter.page_size) params.append('page_size', String(filter.page_size));
      if (filter.sort_by) params.append('sort_by', filter.sort_by);
      if (filter.sort_order) params.append('sort_order', filter.sort_order);

      const res = await fetch(`/api/logs?${params.toString()}`);
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    return await repo.getLogs(filter);
  },

  /**
   * Get Single Log
   */
  async getLogById(id: string): Promise<NormalizedLogRecord | null> {
    try {
      const res = await fetch(`/api/logs/${id}`);
      if (res.ok) {
        const json = await res.json();
        return json.log;
      }
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    return await repo.getLogById(id);
  },

  /**
   * Get SOC Stats
   */
  async getStats(): Promise<SOCStats> {
    try {
      const res = await fetch('/api/stats');
      if (res.ok) {
        const json = await res.json();
        return json.stats;
      }
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    return await repo.getStats();
  },

  /**
   * Get Processing History
   */
  async getHistory(): Promise<ProcessingHistoryItem[]> {
    try {
      const res = await fetch('/api/history');
      if (res.ok) {
        const json = await res.json();
        return json.history;
      }
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    return await repo.getHistory();
  },

  /**
   * Get Parsers
   */
  async getParsers(): Promise<ParserDefinition[]> {
    try {
      const res = await fetch('/api/parsers');
      if (res.ok) {
        const json = await res.json();
        return json.parsers;
      }
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    return await repo.getParsers();
  },

  /**
   * Save Parser
   */
  async saveParser(parser: ParserDefinition): Promise<void> {
    try {
      const res = await fetch('/api/parsers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(parser)
      });
      if (res.ok) return;
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    await repo.saveParser(parser);
  },

  /**
   * Delete Parser
   */
  async deleteParser(id: string): Promise<boolean> {
    try {
      const res = await fetch(`/api/parsers/${id}`, { method: 'DELETE' });
      if (res.ok) return true;
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    return await repo.deleteParser(id);
  },

  /**
   * Load Samples
   */
  async loadSamples(datasetId: string = 'all'): Promise<any> {
    try {
      const res = await fetch('/api/samples/load', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ datasetId })
      });
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // Fallback
    }

    const datasetsToLoad = datasetId && datasetId !== 'all'
      ? SAMPLE_DATASETS.filter(d => d.id === datasetId)
      : SAMPLE_DATASETS;

    for (const dataset of datasetsToLoad) {
      await LogProcessingPipeline.process(dataset.sampleText, {
        fileName: `${dataset.id}.log`,
        formatOverride: dataset.format,
        sourceTypeOverride: dataset.sourceType
      });
    }

    return {
      success: true,
      message: `Loaded sample logs successfully`
    };
  },

  /**
   * Fetch Security Alerts
   */
  async getSecurityAlerts(): Promise<SecurityAlert[]> {
    try {
      const res = await fetch('/api/alerts');
      if (res.ok) {
        const json = await res.json();
        return json.alerts || [];
      }
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    const query = await repo.getLogs({ page: 1, page_size: 1000 });
    return SecurityAnalysisEngine.analyze(query.records);
  },

  /**
   * Reset Repository
   */
  async resetDatabase(): Promise<void> {
    try {
      await fetch('/api/reset', { method: 'POST' });
    } catch {
      // Fallback
    }
    const repo = DatabaseRepository.getInstance();
    await repo.clearAll();
  },

  getSampleDatasets(): SampleDataset[] {
    return SAMPLE_DATASETS;
  }
};
