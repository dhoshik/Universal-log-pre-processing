/**
 * @license
 * SOC Analytics & Intelligence Reports View
 * ULPF - SIH26156 NTRO
 */

import React, { useState } from 'react';
import {
  BarChart3,
  Download,
  Shield,
  Activity,
  Layers,
  CheckCircle,
  AlertTriangle,
  Radio,
  FileSpreadsheet,
  Globe
} from 'lucide-react';
import { SOCStats } from '../../types/ulpf';
import {
  HourlyTimelineChart,
  SeverityDistributionBar,
  SourceTypeBreakdown,
  TrafficVerdictGauge
} from '../charts/Charts';

export const AnalyticsView: React.FC<{ stats: SOCStats | null }> = ({ stats }) => {
  const [reportFormat, setReportFormat] = useState<'csv' | 'json'>('csv');

  if (!stats) {
    return (
      <div className="py-12 text-center text-xs text-slate-500">
        Loading SOC Analytics...
      </div>
    );
  }

  const handleDownloadReport = () => {
    window.open(`/api/export?format=${reportFormat}`, '_blank');
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            Security Intelligence, Correlation & Analytics Reports
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Statistical aggregation across all normalized log sources, threat indicators, and communication graphs.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-md">
            <button
              onClick={() => setReportFormat('csv')}
              className={`px-2.5 py-1 text-xs rounded font-medium transition-colors ${
                reportFormat === 'csv'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              CSV Report
            </button>
            <button
              onClick={() => setReportFormat('json')}
              className={`px-2.5 py-1 text-xs rounded font-medium transition-colors ${
                reportFormat === 'json'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              JSON Export
            </button>
          </div>

          <button
            onClick={handleDownloadReport}
            className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-sm"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Generate & Download Report</span>
          </button>
        </div>
      </div>

      {/* KPI Cards Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-1">
          <span className="text-xs text-slate-400">Total Normalized Events</span>
          <div className="text-2xl font-bold text-white font-mono tabular-nums">
            {stats.total_detected_events.toLocaleString()}
          </div>
          <p className="text-[10px] text-slate-500">Across {stats.supported_log_formats} source formats</p>
        </div>

        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-1">
          <span className="text-xs text-slate-400">Parsing Reliability Rate</span>
          <div className="text-2xl font-bold text-emerald-400 font-mono tabular-nums">
            {stats.parsing_success_rate_percent}%
          </div>
          <p className="text-[10px] text-emerald-400/80">
            {stats.successfully_parsed} parsed / {stats.failed_parsing} failed
          </p>
        </div>

        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-1">
          <span className="text-xs text-slate-400">Auth Failures Flagged</span>
          <div className="text-2xl font-bold text-amber-400 font-mono tabular-nums">
            {stats.failed_auth_count}
          </div>
          <p className="text-[10px] text-amber-400/80">SSH & PAM brute-force checks</p>
        </div>

        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-1">
          <span className="text-xs text-slate-400">Perimeter Verdict Allow/Deny</span>
          <div className="text-2xl font-bold text-cyan-400 font-mono tabular-nums">
            {stats.traffic_verdict.allowed} : {stats.traffic_verdict.blocked}
          </div>
          <p className="text-[10px] text-slate-500">Allow vs Block traffic volume</p>
        </div>
      </div>

      {/* Timeline & Severity Graphs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">
              Log Ingestion & Parsing Timeline
            </h3>
            <span className="text-[11px] text-slate-400 font-mono">UTC Aggregation</span>
          </div>
          <HourlyTimelineChart data={stats.hourly_timeline} />
        </div>

        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">
              Severity Distribution Breakdown
            </h3>
            <span className="text-[11px] text-slate-400">ULPF Normalized Standard</span>
          </div>
          <SeverityDistributionBar distribution={stats.severity_distribution} />
        </div>
      </div>

      {/* Top Source & Destination IP Intelligence */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Source IPs */}
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-blue-400" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Top Communicating Source IPs
              </h3>
            </div>
            <span className="text-[11px] text-slate-400">RFC 1918 Classification</span>
          </div>

          <div className="space-y-2">
            {stats.top_source_ips.length === 0 ? (
              <div className="py-4 text-center text-xs text-slate-500">No source IP records</div>
            ) : (
              stats.top_source_ips.map((item, i) => (
                <div
                  key={i}
                  className="p-2.5 bg-slate-900/60 rounded border border-slate-800 flex items-center justify-between text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="text-slate-500 font-mono text-[11px]">#{i + 1}</span>
                    <span className="font-mono text-white font-semibold">{item.ip}</span>
                    <span
                      className={`text-[9px] px-1.5 py-0.2 rounded font-mono capitalize ${
                        item.ip_type === 'private'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : 'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}
                    >
                      {item.ip_type}
                    </span>
                  </div>
                  <span className="font-mono font-bold text-cyan-400 tabular-nums">
                    {item.count} events
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Destination IPs */}
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Top Targeted Destination IPs
              </h3>
            </div>
            <span className="text-[11px] text-slate-400">Internal Subnets</span>
          </div>

          <div className="space-y-2">
            {stats.top_destination_ips.length === 0 ? (
              <div className="py-4 text-center text-xs text-slate-500">No destination IP records</div>
            ) : (
              stats.top_destination_ips.map((item, i) => (
                <div
                  key={i}
                  className="p-2.5 bg-slate-900/60 rounded border border-slate-800 flex items-center justify-between text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="text-slate-500 font-mono text-[11px]">#{i + 1}</span>
                    <span className="font-mono text-white font-semibold">{item.ip}</span>
                    <span
                      className={`text-[9px] px-1.5 py-0.2 rounded font-mono capitalize ${
                        item.ip_type === 'private'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : 'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}
                    >
                      {item.ip_type}
                    </span>
                  </div>
                  <span className="font-mono font-bold text-cyan-400 tabular-nums">
                    {item.count} events
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Traffic Verdict and Source Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider pb-2 border-b border-slate-800">
            Perimeter Firewall Allow vs Deny Ratio
          </h3>
          <TrafficVerdictGauge
            allowed={stats.traffic_verdict.allowed}
            blocked={stats.traffic_verdict.blocked}
            other={stats.traffic_verdict.other}
          />
        </div>

        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider pb-2 border-b border-slate-800">
            Log Source Distribution
          </h3>
          <SourceTypeBreakdown distribution={stats.source_type_distribution} />
        </div>
      </div>
    </div>
  );
};
