/**
 * @license
 * SOC Overview Dashboard View
 * ULPF - SIH26156 NTRO
 */

import React from 'react';
import {
  FileText,
  CheckCircle,
  XCircle,
  Cpu,
  Layers,
  ArrowUpRight,
  TrendingUp,
  AlertTriangle,
  UploadCloud,
  FileCheck2,
  Clock,
  Sparkles
} from 'lucide-react';
import { ProcessingHistoryItem, SOCStats } from '../../types/ulpf';
import {
  HourlyTimelineChart,
  SeverityDistributionBar,
  SourceTypeBreakdown,
  TrafficVerdictGauge
} from '../charts/Charts';

interface DashboardViewProps {
  stats: SOCStats | null;
  history: ProcessingHistoryItem[];
  onNavigate: (tabId: string) => void;
  onLoadSamples: () => void;
  isLoading: boolean;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  stats,
  history,
  onNavigate,
  onLoadSamples,
  isLoading
}) => {
  if (!stats || stats.total_logs_processed === 0) {
    return (
      <div className="space-y-6">
        <div className="p-8 bg-[#11192d] border border-slate-800 rounded-xl text-center max-w-2xl mx-auto my-12">
          <div className="w-16 h-16 rounded-2xl bg-blue-600/10 border border-blue-500/20 text-blue-400 mx-auto flex items-center justify-center mb-4">
            <Layers className="w-8 h-8" />
          </div>
          <h2 className="text-xl font-bold text-white mb-2">
            No Security Logs Ingested Yet
          </h2>
          <p className="text-sm text-slate-400 max-w-md mx-auto mb-6">
            The Universal Log Pre-processing Framework is ready to ingest, parse, normalize, and enrich logs across 10 distinct security formats.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-3">
            <button
              onClick={onLoadSamples}
              disabled={isLoading}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold flex items-center gap-2 shadow-lg shadow-blue-600/20 transition-all disabled:opacity-50"
            >
              <Sparkles className="w-4 h-4" />
              <span>Load Realistic Sample Datasets (Firewall, Syslog, CEF, Web, Auth)</span>
            </button>
            <button
              onClick={() => onNavigate('upload')}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-2 transition-colors"
            >
              <UploadCloud className="w-4 h-4" />
              <span>Upload Your Own Log File</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Banner / Heading */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold text-white tracking-tight">
              Security Operations Center (SOC) Log Telemetry
            </h1>
            <span className="text-xs px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800 font-mono">
              Live Pipeline
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time multi-source log normalization and threat enrichment metrics for NTRO SIH 2026.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => onNavigate('upload')}
            className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-medium flex items-center gap-1.5 transition-colors shadow-sm"
          >
            <UploadCloud className="w-3.5 h-3.5" />
            <span>Ingest New Logs</span>
          </button>
          <button
            onClick={() => onNavigate('explorer')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md text-xs font-medium flex items-center gap-1.5 transition-colors"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>Explore Logs</span>
          </button>
        </div>
      </div>

      {/* KPI Statistic Cards (All from real database data) */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        {/* Total Logs Received */}
        <div className="p-3.5 bg-[#11192d] border border-slate-800 rounded-lg relative overflow-hidden">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Logs Received</span>
            <Layers className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-xl font-bold text-white font-mono tabular-nums">
            {stats.total_logs_received.toLocaleString()}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">100% Ingested</div>
        </div>

        {/* Successfully Parsed */}
        <div className="p-3.5 bg-[#11192d] border border-slate-800 rounded-lg">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Parsed Records</span>
            <CheckCircle className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-xl font-bold text-emerald-400 font-mono tabular-nums">
            {stats.successfully_parsed.toLocaleString()}
          </div>
          <div className="text-[10px] text-emerald-400/80 font-mono mt-1">
            {stats.parsing_success_rate_percent}% success rate
          </div>
        </div>

        {/* Failed Parsing */}
        <div className="p-3.5 bg-[#11192d] border border-slate-800 rounded-lg">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Parsing Failures</span>
            <XCircle className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-xl font-bold text-red-400 font-mono tabular-nums">
            {stats.failed_parsing.toLocaleString()}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">Isolated error report</div>
        </div>

        {/* Supported Formats */}
        <div className="p-3.5 bg-[#11192d] border border-slate-800 rounded-lg">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Supported Formats</span>
            <Cpu className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-xl font-bold text-cyan-400 font-mono tabular-nums">
            {stats.supported_log_formats}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">Extensible parsers</div>
        </div>

        {/* Detected Events */}
        <div className="p-3.5 bg-[#11192d] border border-slate-800 rounded-lg">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Total Events</span>
            <FileCheck2 className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-xl font-bold text-white font-mono tabular-nums">
            {stats.total_detected_events.toLocaleString()}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">Normalized schema</div>
        </div>

        {/* Suspicious Alerts */}
        <div className="p-3.5 bg-[#11192d] border border-slate-800 rounded-lg">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Threat Indicators</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-xl font-bold text-amber-400 font-mono tabular-nums">
            {stats.suspicious_event_count}
          </div>
          <div className="text-[10px] text-amber-400/80 mt-1">Enriched rules</div>
        </div>
      </div>

      {/* Main Charts Section (2 Columns) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Timeline & Severity */}
        <div className="lg:col-span-2 space-y-6">
          {/* Logs Processed Over Time */}
          <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-blue-400" />
                <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                  Log Processing Volume Over Time
                </h3>
              </div>
              <span className="text-[11px] text-slate-400 font-mono">Hourly UTC Distribution</span>
            </div>
            <HourlyTimelineChart data={stats.hourly_timeline} />
          </div>

          {/* Event Severity Distribution */}
          <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Event Severity Classification
              </h3>
              <span className="text-[11px] text-slate-400">Standardized Scale</span>
            </div>
            <SeverityDistributionBar distribution={stats.severity_distribution} />
          </div>

          {/* Allowed vs Blocked Traffic Verdict */}
          <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Firewall & Perimeter Traffic Verdict
              </h3>
              <span className="text-[11px] text-slate-400">Allow vs Block Ratio</span>
            </div>
            <TrafficVerdictGauge
              allowed={stats.traffic_verdict.allowed}
              blocked={stats.traffic_verdict.blocked}
              other={stats.traffic_verdict.other}
            />
          </div>
        </div>

        {/* Right 1 Col: Log Source Distribution & Top Attacking/Target IPs */}
        <div className="space-y-6">
          {/* Source Breakdown */}
          <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Logs by Source Type
              </h3>
              <span className="text-[11px] text-slate-400 font-mono">
                {Object.keys(stats.source_type_distribution).length} Active Sources
              </span>
            </div>
            <SourceTypeBreakdown distribution={stats.source_type_distribution} />
          </div>

          {/* Frequent Source IPs */}
          <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Top Communicating Source IPs
              </h3>
              <span className="text-[11px] text-slate-400">Classified RFC 1918</span>
            </div>
            <div className="space-y-2">
              {stats.top_source_ips.slice(0, 5).map((item, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between p-2 bg-slate-900/60 rounded border border-slate-800/80 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-slate-200">{item.ip}</span>
                    <span
                      className={`text-[9px] px-1.5 py-0.2 rounded font-mono ${
                        item.ip_type === 'private'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : 'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}
                    >
                      {item.ip_type}
                    </span>
                  </div>
                  <span className="font-mono font-bold text-white tabular-nums">
                    {item.count} events
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Recent Activity Table */}
      <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <div>
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">
              Recent Log Ingestion & Processing Activity
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Live audit stream of uploaded files and batch normalization runs.
            </p>
          </div>
          <button
            onClick={() => onNavigate('upload')}
            className="text-xs text-blue-400 hover:text-blue-300 font-medium flex items-center gap-1"
          >
            <span>Upload batch</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>

        {history.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-500">
            No file upload history recorded.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 px-3 font-medium">File Name</th>
                  <th className="py-2 px-3 font-medium">Log Source</th>
                  <th className="py-2 px-3 font-medium">Detected Format</th>
                  <th className="py-2 px-3 font-medium text-right">Total Records</th>
                  <th className="py-2 px-3 font-medium text-right">Parsed</th>
                  <th className="py-2 px-3 font-medium text-right">Failed</th>
                  <th className="py-2 px-3 font-medium">Status</th>
                  <th className="py-2 px-3 font-medium">Upload Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {history.slice(0, 6).map(item => (
                  <tr key={item.id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="py-2.5 px-3 text-slate-200 font-medium truncate max-w-[180px]">
                      {item.file_name}
                    </td>
                    <td className="py-2.5 px-3 text-slate-400 capitalize">
                      {item.log_source.replace('_', ' ')}
                    </td>
                    <td className="py-2.5 px-3 text-cyan-400">
                      {item.log_format}
                    </td>
                    <td className="py-2.5 px-3 text-right text-slate-200 tabular-nums">
                      {item.total_records}
                    </td>
                    <td className="py-2.5 px-3 text-right text-emerald-400 tabular-nums">
                      {item.parsed_records}
                    </td>
                    <td className="py-2.5 px-3 text-right text-red-400 tabular-nums">
                      {item.failed_records}
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        item.status === 'completed'
                          ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                          : 'bg-red-950 text-red-400 border border-red-800'
                      }`}>
                        {item.status.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-400 text-[11px]">
                      {new Date(item.upload_time).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
