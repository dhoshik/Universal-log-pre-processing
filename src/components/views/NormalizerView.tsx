/**
 * @license
 * Universal Log Normalization Engine View (Core Feature)
 * ULPF - SIH26156 NTRO
 */

import React, { useState, useEffect } from 'react';
import {
  Layers,
  FileCode,
  Terminal,
  CheckCircle2,
  AlertTriangle,
  Download,
  Copy,
  Check,
  Sparkles,
  ArrowRight,
  ShieldCheck,
  RefreshCw
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { NormalizedLogRecord } from '../../types/ulpf';
import { UniversalNormalizer } from '../../engine/normalizer';

export const NormalizerView: React.FC<{ onNavigate: (tab: string) => void }> = ({ onNavigate }) => {
  const [logs, setLogs] = useState<NormalizedLogRecord[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [copied, setCopied] = useState<boolean>(false);

  const fetchRecords = async () => {
    setIsLoading(true);
    try {
      const res = await ULPF_API.getLogs({ page: 1, page_size: 50 });
      setLogs(res.records);
      setSelectedIndex(0);
    } catch {
      // Fallback
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchRecords();
  }, []);

  const currentLog = logs[selectedIndex] || null;

  const copyJson = () => {
    if (!currentLog) return;
    navigator.clipboard.writeText(JSON.stringify(currentLog, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const downloadAllNormalizedJson = () => {
    const blob = new Blob([JSON.stringify(logs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ulpf_normalized_logs_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const schemaValidation = currentLog ? UniversalNormalizer.validateSchema(currentLog) : null;

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold text-white tracking-tight">
              Universal Log Normalization Engine
            </h1>
            <span className="text-xs px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800 font-mono font-semibold">
              Core Architecture
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Ingests heterogeneous structures (CEF, LEEF, Syslog, Web, Firewall, Windows, Linux) and converts them into a unified, validated JSON security schema.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchRecords}
            disabled={isLoading}
            className="p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded transition-colors"
            title="Refresh records"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin text-blue-400' : ''}`} />
          </button>
          <button
            onClick={downloadAllNormalizedJson}
            disabled={logs.length === 0}
            className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-sm disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download All Normalized JSON ({logs.length})</span>
          </button>
        </div>
      </div>

      {logs.length === 0 ? (
        <div className="p-12 bg-[#11192d] border border-slate-800 rounded-xl text-center space-y-4">
          <Layers className="w-10 h-10 text-slate-600 mx-auto" />
          <h3 className="text-sm font-bold text-white">No Normalized Records to Display</h3>
          <p className="text-xs text-slate-400 max-w-sm mx-auto">
            Upload logs or load sample datasets to view real-time side-by-side normalizations.
          </p>
          <button
            onClick={() => onNavigate('upload')}
            className="px-4 py-2 bg-blue-600 text-white rounded-md text-xs font-semibold"
          >
            Go to Upload Center
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {/* Horizontal Record Selector Bar */}
          <div className="p-3 bg-[#11192d] border border-slate-800 rounded-lg flex items-center gap-2 overflow-x-auto">
            <span className="text-[11px] text-slate-400 font-mono shrink-0 mr-1">
              Select Record ({logs.length}):
            </span>
            <div className="flex items-center gap-1.5">
              {logs.map((log, idx) => (
                <button
                  key={log.event_id}
                  onClick={() => setSelectedIndex(idx)}
                  className={`px-2.5 py-1 text-xs rounded font-mono transition-colors shrink-0 ${
                    selectedIndex === idx
                      ? 'bg-blue-600 text-white font-bold shadow-sm'
                      : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800'
                  }`}
                >
                  {log.event_id} ({log.source.type})
                </button>
              ))}
            </div>
          </div>

          {currentLog && (
            <div className="space-y-4">
              {/* Schema Compliance Verification Badge */}
              <div className="p-3 bg-[#11192d] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  <span className="font-semibold text-white">ULPF Schema Invariants Verification:</span>
                  {schemaValidation?.valid ? (
                    <span className="text-emerald-400 font-mono flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Strict Schema Compliant (100% Invariants Passed)
                    </span>
                  ) : (
                    <span className="text-red-400 font-mono flex items-center gap-1">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      Validation Warnings ({schemaValidation?.errors.length})
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={copyJson}
                    className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-xs flex items-center gap-1 transition-colors"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copied ? 'Copied' : 'Copy JSON'}</span>
                  </button>
                </div>
              </div>

              {/* Side-by-Side Comparison Container */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* Left Panel: Raw Unmodified Log */}
                <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
                      <div className="flex items-center gap-2">
                        <Terminal className="w-4 h-4 text-slate-400" />
                        <span className="font-bold text-white uppercase tracking-wider">
                          1. Original Unmodified Log
                        </span>
                      </div>
                      <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-400 font-mono text-[11px]">
                        Format: {currentLog.format_detected}
                      </span>
                    </div>

                    <div className="mt-3 p-3.5 bg-[#080d1a] border border-slate-800 rounded-lg font-mono text-xs text-slate-200 leading-relaxed break-all select-all whitespace-pre-wrap">
                      {currentLog.raw_log}
                    </div>

                    {/* Breakdown of mapped original fields */}
                    <div className="mt-4 space-y-2">
                      <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider block">
                        Source Field Normalization Map:
                      </span>
                      <div className="grid grid-cols-2 gap-2 text-xs">
                        <div className="p-2 bg-slate-900/60 rounded border border-slate-800/80">
                          <span className="text-slate-500 block text-[10px]">Source Identity:</span>
                          <span className="font-mono text-white font-medium">{currentLog.source.type}</span>
                        </div>
                        <div className="p-2 bg-slate-900/60 rounded border border-slate-800/80">
                          <span className="text-slate-500 block text-[10px]">Target Event Action:</span>
                          <span className="font-mono text-emerald-400 font-medium">{currentLog.event.action}</span>
                        </div>
                        <div className="p-2 bg-slate-900/60 rounded border border-slate-800/80">
                          <span className="text-slate-500 block text-[10px]">Target Category:</span>
                          <span className="font-mono text-blue-400 font-medium">{currentLog.event.category}</span>
                        </div>
                        <div className="p-2 bg-slate-900/60 rounded border border-slate-800/80">
                          <span className="text-slate-500 block text-[10px]">Network Protocol:</span>
                          <span className="font-mono text-cyan-400 font-medium">{currentLog.network.protocol || 'N/A'}</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="pt-3 border-t border-slate-800/60 text-[11px] text-slate-400">
                    <span className="text-slate-500">Processing Status:</span>{' '}
                    <span className="text-emerald-400 font-mono font-bold uppercase">{currentLog.processing_status}</span>
                  </div>
                </div>

                {/* Right Panel: Universal Normalized Schema JSON */}
                <div className="p-4 bg-[#11192d] border border-emerald-950/80 rounded-xl space-y-3">
                  <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
                    <div className="flex items-center gap-2">
                      <FileCode className="w-4 h-4 text-emerald-400" />
                      <span className="font-bold text-emerald-400 uppercase tracking-wider">
                        2. Universal Normalized Schema JSON
                      </span>
                    </div>
                    <span className="text-[11px] text-slate-400 font-mono">
                      ULPF Security Standard
                    </span>
                  </div>

                  <div className="p-3.5 bg-[#080d1a] border border-emerald-950 rounded-lg font-mono text-xs text-emerald-300 overflow-x-auto max-h-[460px]">
                    <pre className="text-[11px] leading-relaxed">{JSON.stringify(currentLog, null, 2)}</pre>
                  </div>
                </div>
              </div>

              {/* Specification explanation card */}
              <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-2 text-xs">
                <h4 className="font-bold text-white uppercase tracking-wider text-[11px]">
                  How ULPF Solves Heterogeneous Log Processing:
                </h4>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-slate-300">
                  <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800">
                    <span className="font-semibold text-blue-400 block mb-1">Standardized Timestamps</span>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      Converts BSD Syslog, Epoch ms, Apache CLF, and Windows SystemTime into strict ISO 8601 UTC for chronological timeline correlation.
                    </p>
                  </div>
                  <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800">
                    <span className="font-semibold text-cyan-400 block mb-1">Unified Addressing</span>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      Standardizes client/server, src/dst, and host IP representations while validating ports and classifying RFC 1918 private vs public scope.
                    </p>
                  </div>
                  <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800">
                    <span className="font-semibold text-emerald-400 block mb-1">Raw Log Preservation</span>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      Preserves 100% of the original unmodified log text in <code className="text-emerald-300">raw_log</code> along with vendor-specific extra fields for forensic integrity.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
