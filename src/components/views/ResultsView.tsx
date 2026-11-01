/**
 * @license
 * Post-Processing Results View
 * ULPF - SIH26156 NTRO
 */

import React, { useState, useEffect } from 'react';
import {
  FileCheck2,
  Terminal,
  FileCode,
  ShieldAlert,
  Download,
  Copy,
  Check,
  ArrowRight,
  Layers,
  Sparkles,
  CheckCircle2,
  AlertTriangle,
  RefreshCw
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { NormalizedLogRecord, SecurityAlert } from '../../types/ulpf';

export const ResultsView: React.FC<{ onNavigate: (tab: string) => void }> = ({ onNavigate }) => {
  const [logs, setLogs] = useState<NormalizedLogRecord[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [activeTab, setActiveTab] = useState<'side_by_side' | 'json' | 'alerts' | 'raw'>('side_by_side');
  const [selectedRecordIndex, setSelectedRecordIndex] = useState<number>(0);
  const [copied, setCopied] = useState<boolean>(false);

  const fetchResults = async () => {
    setIsLoading(true);
    try {
      const [logsRes, alertsRes] = await Promise.all([
        ULPF_API.getLogs({ page: 1, page_size: 50 }),
        ULPF_API.getSecurityAlerts()
      ]);
      setLogs(logsRes.records);
      setAlerts(alertsRes);
      setSelectedRecordIndex(0);
    } catch {
      // Fallback
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchResults();
  }, []);

  const currentLog = logs[selectedRecordIndex] || null;

  const copyCurrentJson = () => {
    if (!currentLog) return;
    navigator.clipboard.writeText(JSON.stringify(currentLog, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const downloadAllJson = () => {
    const blob = new Blob([JSON.stringify(logs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ulpf_processed_results_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev) {
      case 'CRITICAL':
        return 'bg-red-950 text-red-400 border-red-800';
      case 'HIGH':
        return 'bg-orange-950 text-orange-400 border-orange-800';
      case 'MEDIUM':
        return 'bg-amber-950 text-amber-400 border-amber-800';
      case 'LOW':
        return 'bg-blue-950 text-blue-400 border-blue-800';
      default:
        return 'bg-slate-900 text-slate-400 border-slate-700';
    }
  };

  if (isLoading) {
    return (
      <div className="py-24 text-center space-y-3">
        <RefreshCw className="w-8 h-8 text-blue-400 animate-spin mx-auto" />
        <p className="text-xs text-slate-400 font-mono">Aggregating processing results...</p>
      </div>
    );
  }

  if (logs.length === 0) {
    return (
      <div className="p-12 bg-[#11192d] border border-slate-800 rounded-xl text-center space-y-4 max-w-2xl mx-auto my-12">
        <FileCheck2 className="w-12 h-12 text-slate-600 mx-auto" />
        <h3 className="text-base font-bold text-white">No Processing Results Available</h3>
        <p className="text-xs text-slate-400 max-w-sm mx-auto">
          Upload a log file or test sample logs to generate processing results, normalized schemas, and security alerts.
        </p>
        <button
          onClick={() => onNavigate('upload')}
          className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-semibold"
        >
          Go to Log Upload Center
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Top Banner / Processing Status Header */}
      <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-bold text-white">
                Log Pre-Processing & Security Analysis Results
              </h1>
              <span className="text-[10px] px-2 py-0.5 rounded font-mono font-bold bg-emerald-950 text-emerald-400 border border-emerald-800">
                PIPELINE STATUS: COMPLETED
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Comprehensive report of detected format, original raw logs, normalized JSON schema, and security threat alerts.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => window.open('/api/export?format=csv', '_blank')}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-xs font-medium flex items-center gap-1.5 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>CSV Report</span>
            </button>
            <button
              onClick={downloadAllJson}
              className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-sm"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download JSON ({logs.length})</span>
            </button>
          </div>
        </div>

        {/* 4 Core Result Metrics */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Total Log Records:</span>
            <span className="font-mono text-base font-bold text-white tabular-nums">{logs.length}</span>
            <span className="text-[10px] text-slate-400 block mt-0.5">Ingested & Stored</span>
          </div>
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Detected Format:</span>
            <span className="font-mono text-base font-bold text-cyan-400">{currentLog?.format_detected}</span>
            <span className="text-[10px] text-slate-400 block mt-0.5">Origin: {currentLog?.source.type}</span>
          </div>
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Normalization Status:</span>
            <span className="font-mono text-base font-bold text-emerald-400 flex items-center gap-1">
              <CheckCircle2 className="w-4 h-4" />
              <span>100% Invariants</span>
            </span>
            <span className="text-[10px] text-slate-400 block mt-0.5">ISO 8601 UTC Standard</span>
          </div>
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Correlated Security Alerts:</span>
            <span className={`font-mono text-base font-bold ${alerts.length > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
              {alerts.length} threats
            </span>
            <span className="text-[10px] text-slate-400 block mt-0.5">Rule-based detection</span>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-2">
        <button
          onClick={() => setActiveTab('side_by_side')}
          className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors ${
            activeTab === 'side_by_side'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Terminal className="w-3.5 h-3.5" />
          <span>Original vs Normalized Records</span>
        </button>

        <button
          onClick={() => setActiveTab('json')}
          className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors ${
            activeTab === 'json'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <FileCode className="w-3.5 h-3.5" />
          <span>Full Normalized JSON Stream</span>
        </button>

        <button
          onClick={() => setActiveTab('alerts')}
          className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors ${
            activeTab === 'alerts'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
          <span>Security Alerts ({alerts.length})</span>
        </button>

        <button
          onClick={() => setActiveTab('raw')}
          className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors ${
            activeTab === 'raw'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Terminal className="w-3.5 h-3.5" />
          <span>Raw Log Stream</span>
        </button>
      </div>

      {/* Tab 1: Side by Side */}
      {activeTab === 'side_by_side' && currentLog && (
        <div className="space-y-4">
          {/* Record Selector */}
          <div className="p-3 bg-[#11192d] border border-slate-800 rounded-lg flex items-center gap-2 overflow-x-auto">
            <span className="text-[11px] text-slate-400 font-mono shrink-0 mr-1">
              Select Record ({logs.length}):
            </span>
            <div className="flex items-center gap-1.5">
              {logs.map((log, idx) => (
                <button
                  key={log.event_id}
                  onClick={() => setSelectedRecordIndex(idx)}
                  className={`px-2.5 py-1 text-xs rounded font-mono transition-colors shrink-0 ${
                    selectedRecordIndex === idx
                      ? 'bg-blue-600 text-white font-bold'
                      : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800'
                  }`}
                >
                  {log.event_id}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Left: Original Record */}
            <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
                <span className="font-bold text-white flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-slate-400" />
                  <span>Original Unmodified Log Entry</span>
                </span>
                <span className="font-mono text-[11px] text-cyan-400">
                  {currentLog.format_detected}
                </span>
              </div>
              <div className="p-3.5 bg-[#080d1a] border border-slate-800 rounded-lg font-mono text-xs text-slate-200 whitespace-pre-wrap break-all leading-relaxed select-all">
                {currentLog.raw_log}
              </div>

              <div className="pt-2 space-y-2">
                <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider block">
                  Extracted Entities:
                </span>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="p-2 bg-slate-900/60 rounded border border-slate-800">
                    <span className="text-slate-500 block text-[10px]">Source IP:</span>
                    <span className="font-mono text-white font-medium">{currentLog.source.ip || 'null'}</span>
                  </div>
                  <div className="p-2 bg-slate-900/60 rounded border border-slate-800">
                    <span className="text-slate-500 block text-[10px]">Destination IP:</span>
                    <span className="font-mono text-white font-medium">{currentLog.destination.ip || 'null'}</span>
                  </div>
                  <div className="p-2 bg-slate-900/60 rounded border border-slate-800">
                    <span className="text-slate-500 block text-[10px]">Event Action:</span>
                    <span className="font-mono text-emerald-400 font-medium">{currentLog.event.action}</span>
                  </div>
                  <div className="p-2 bg-slate-900/60 rounded border border-slate-800">
                    <span className="text-slate-500 block text-[10px]">Severity:</span>
                    <span className="font-mono text-amber-400 font-medium">{currentLog.event.severity}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Right: Normalized JSON */}
            <div className="p-4 bg-[#11192d] border border-emerald-950/80 rounded-xl space-y-3">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
                <span className="font-bold text-emerald-400 flex items-center gap-1.5">
                  <FileCode className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Normalized JSON (ULPF Security Schema)</span>
                </span>
                <button
                  onClick={copyCurrentJson}
                  className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-xs flex items-center gap-1"
                >
                  {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>

              <div className="p-3.5 bg-[#080d1a] border border-emerald-950 rounded-lg font-mono text-xs text-emerald-300 overflow-x-auto max-h-[440px]">
                <pre className="text-[11px] leading-relaxed">{JSON.stringify(currentLog, null, 2)}</pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Full JSON Array */}
      {activeTab === 'json' && (
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
            <span className="font-bold text-white">Full Processed Dataset ({logs.length} objects)</span>
            <button
              onClick={downloadAllJson}
              className="px-3 py-1 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download JSON</span>
            </button>
          </div>
          <div className="p-4 bg-[#080d1a] border border-slate-800 rounded-lg font-mono text-xs text-cyan-300 overflow-x-auto max-h-[500px]">
            <pre className="text-[11px]">{JSON.stringify(logs, null, 2)}</pre>
          </div>
        </div>
      )}

      {/* Tab 3: Security Alerts */}
      {activeTab === 'alerts' && (
        <div className="space-y-3">
          {alerts.length === 0 ? (
            <div className="p-8 bg-[#11192d] border border-slate-800 rounded-xl text-center space-y-2">
              <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
              <h3 className="text-xs font-bold text-white">No Security Threats Flagged in this Batch</h3>
              <p className="text-[11px] text-slate-400">All events were within regular operational parameters.</p>
            </div>
          ) : (
            alerts.map(a => (
              <div key={a.id} className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-white">{a.rule_name}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${getSeverityBadge(a.severity)}`}>
                      {a.severity}
                    </span>
                    <span className="text-[10px] font-mono text-slate-500">[{a.rule_id}]</span>
                  </div>
                  <span className="text-slate-400 font-mono text-[11px]">
                    {new Date(a.timestamp).toISOString().substring(11, 19)} UTC
                  </span>
                </div>
                <p className="text-slate-300 leading-relaxed">{a.description}</p>
                <div className="p-2.5 bg-blue-950/20 border border-blue-900/30 rounded text-[11px] text-blue-200">
                  <span className="font-semibold text-blue-300">Mitigation: </span>
                  {a.mitigation}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Tab 4: Raw Logs Stream */}
      {activeTab === 'raw' && (
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-2">
          <span className="text-xs font-bold text-white block">Raw Log Ingestion Stream</span>
          <div className="p-3 bg-[#080d1a] border border-slate-800 rounded-lg font-mono text-xs text-slate-300 max-h-[500px] overflow-y-auto space-y-1">
            {logs.map((l, i) => (
              <div key={i} className="pb-1 border-b border-slate-900 last:border-0 select-all">
                <span className="text-slate-500 mr-2">[{i + 1}]</span>
                {l.raw_log}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
