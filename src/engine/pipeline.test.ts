/**
 * @license
 * Unit Tests for ULPF Engine: Detection, Parsing, Normalization & Enrichment
 * ULPF - SIH26156 NTRO
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import { LogFormatDetector } from './detection';
import { UniversalParserOrchestrator } from './parsers';
import { UniversalNormalizer } from './normalizer';
import { LogEnricher } from './enrichment';
import { SAMPLE_DATASETS } from './samples';
import { DatabaseRepository } from '../db/repository';

test('Format Detector identifies CEF logs accurately', () => {
  const sample = 'CEF:0|CheckPoint|VPN-1 & FireWall-1|9.0|drop|Drop Packet|High|src=198.51.100.77 dst=10.0.0.25 spt=49812 dpt=22';
  const det = LogFormatDetector.detect(sample);
  assert.equal(det.detected_format, 'CEF');
  assert.equal(det.detected_source, 'cef');
  assert.ok(det.confidence >= 80);
});

test('Format Detector identifies Cisco ASA Firewall logs accurately', () => {
  const sample = '%ASA-4-106023: Deny tcp src outside:198.51.100.23/49152 dst inside:192.168.1.100/443';
  const det = LogFormatDetector.detect(sample);
  assert.equal(det.detected_format, 'Firewall_ASA');
  assert.equal(det.detected_source, 'firewall');
  assert.ok(det.confidence >= 80);
});

test('Format Detector identifies Linux Auth sshd logs', () => {
  const sample = 'Nov  1 04:22:19 bastion-01 sshd[28491]: Failed password for root from 192.168.1.150 port 52314 ssh2';
  const det = LogFormatDetector.detect(sample);
  assert.equal(det.detected_format, 'Linux_Auth');
  assert.equal(det.detected_source, 'linux_auth');
});

test('Format Detector identifies Nginx/Apache Combined Log Format', () => {
  const sample = '192.168.1.45 - - [01/Nov/2026:10:14:22 +0000] "GET /index.html HTTP/1.1" 200 4521 "https://portal.ntro.gov.in" "Mozilla/5.0"';
  const det = LogFormatDetector.detect(sample);
  assert.equal(det.detected_format, 'Combined_Log_Format');
  assert.ok(det.confidence >= 80);
});

test('Universal Parser extracts fields from CEF log', () => {
  const sample = 'CEF:0|CheckPoint|VPN-1 & FireWall-1|9.0|drop|Drop Packet|High|src=198.51.100.77 dst=10.0.0.25 spt=49812 dpt=22 proto=TCP act=drop msg=Firewall rule #14 blocked unauthorized SSH';
  const results = UniversalParserOrchestrator.parse(sample, 'CEF', 'cef');
  assert.equal(results.length, 1);
  const p = results[0].parsed;
  assert.ok(p !== null);
  assert.equal(p.source_ip, '198.51.100.77');
  assert.equal(p.destination_ip, '10.0.0.25');
  assert.equal(p.source_port, 49812);
  assert.equal(p.destination_port, 22);
  assert.equal(p.protocol, 'TCP');
  assert.equal(p.action, 'drop');
});

test('Universal Normalizer outputs valid schema and preserves raw log', () => {
  const raw = 'CEF:0|CheckPoint|Firewall|9.0|drop|Drop Packet|High|src=198.51.100.77 dst=10.0.0.25 spt=49812 dpt=22 proto=TCP act=drop';
  const results = UniversalParserOrchestrator.parse(raw, 'CEF', 'cef');
  const normalized = UniversalNormalizer.normalize(raw, results[0].parsed, 'cef', 'CEF');

  assert.ok(normalized.event_id.startsWith('ULPF-'));
  assert.equal(normalized.source.ip, '198.51.100.77');
  assert.equal(normalized.source.port, 49812);
  assert.equal(normalized.destination.ip, '10.0.0.25');
  assert.equal(normalized.destination.port, 22);
  assert.equal(normalized.network.protocol, 'TCP');
  assert.equal(normalized.event.action, 'DROP');
  assert.equal(normalized.raw_log, raw);
  assert.equal(normalized.processing_status, 'success');

  const validation = UniversalNormalizer.validateSchema(normalized);
  assert.equal(validation.valid, true);
});

test('Log Enricher classifies RFC 1918 Private vs Public IPs', () => {
  assert.equal(LogEnricher.classifyIp('192.168.1.10'), 'private');
  assert.equal(LogEnricher.classifyIp('10.0.0.5'), 'private');
  assert.equal(LogEnricher.classifyIp('172.16.5.20'), 'private');
  assert.equal(LogEnricher.classifyIp('127.0.0.1'), 'loopback');
  assert.equal(LogEnricher.classifyIp('203.0.113.88'), 'public');
  assert.equal(LogEnricher.classifyIp('185.220.101.5'), 'public');
});

test('Log Enricher flags SQL injection and directory traversal attacks', () => {
  const sqliLog = 'GET /search.php?id=1 UNION SELECT username,password FROM users-- HTTP/1.1';
  const sqliEnrichment = LogEnricher.enrich({ url: sqliLog } as any, sqliLog);
  assert.equal(sqliEnrichment.is_suspicious, true);
  assert.ok(sqliEnrichment.suspicious_reasons.some(r => r.includes('SQL injection')));

  const traversalLog = 'GET /static/../../etc/passwd HTTP/1.1';
  const travEnrichment = LogEnricher.enrich({ url: traversalLog } as any, traversalLog);
  assert.equal(travEnrichment.is_suspicious, true);
  assert.ok(travEnrichment.suspicious_reasons.some(r => r.includes('path traversal')));
});

test('Database Repository can seed sample datasets and calculate SOC stats', async () => {
  const repo = DatabaseRepository.getInstance();
  await repo.clearAll();

  // Load sample dataset
  const dataset = SAMPLE_DATASETS[0]; // Cisco ASA
  const parsedItems = UniversalParserOrchestrator.parse(dataset.sampleText, dataset.format, dataset.sourceType);
  const normalizedRecords = parsedItems.map(p => UniversalNormalizer.normalize(p.raw, p.parsed, p.source_type, p.format));

  await repo.insertBatch(normalizedRecords);

  const stats = await repo.getStats();
  assert.equal(stats.total_logs_received, normalizedRecords.length);
  assert.ok(stats.successfully_parsed > 0);
  assert.ok(stats.top_source_ips.length > 0);

  const query = await repo.getLogs({ page: 1, page_size: 10 });
  assert.equal(query.total, normalizedRecords.length);
  assert.equal(query.records.length, normalizedRecords.length);
});
