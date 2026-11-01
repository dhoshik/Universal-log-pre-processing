/**
 * @license
 * Detailed Event Inspector (Raw vs Normalized Schema Side-by-Side)
 * ULPF - SIH26156 NTRO
 */

import React, { useState } from 'react';
import {
  X,
  Copy,
  Check,
  ShieldAlert,
  Terminal,
  FileCode,
  Sparkles,
  ArrowRight,
  Download
} from 'lucide-react';
import { NormalizedLogRecord } from '../types/ulpf';

interface LogDetailsModalProps {
  log: NormalizedLogRecord | null;
  onClose: () => void;
}

export const LogDetailsModal: React.FC<LogDetailsModalProps> = ({ log, onClose }) => {
  const [copied, setCopied] = useState(false);
  const [activeTab, setActiveTab] = useState<'side_by_side' | 'json' | 'enrichment'>('side_by_side');

  if (!log) return null;

  const copyJson = () => {
    navigator.clipboard.writeText(JSON.stringify(log, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const downloadJson = () => {
    const blob = new Blob([JSON.stringify(log, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${log.event_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev) {
      case 'CRITICAL':
        return 'bg-red-950/80 text-red-400 border-red-800';
      case 'HIGH':
        return 'bg-orange-950/80 text-orange-400 border-orange-800';
      case 'MEDIUM':
        return 'bg-amber-950/80 text-amber-400 border-amber-800';
      case 'LOW':
        return 'bg-blue-950/80 text-blue-400 border-blue-800';
      default:
        return 'bg-slate-900 text-slate-400 border-slate-700';
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="bg-[#10172a] border border-slate-700 rounded-xl w-full max-w-5xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="p-4 border-b border-slate-800 flex items-center justify-between bg-[#0d1424]">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-blue-950 border border-blue-800 rounded-lg text-blue-400">
              <Terminal className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-base font-bold text-white font-mono">{log.event_id}</h3>
                <span className={`text-[10px] px-2 py-0.5 rounded border font-semibold ${getSeverityBadge(log.event.severity)}`}>
                  {log.event.severity}
                </span>
                <span className="text-[10px] text-slate-400 border border-slate-800 px-2 py-0.5 rounded bg-slate-900 font-mono">
                  {log.format_detected}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5 font-mono">
                {log.timestamp} · Source: {log.source.type}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={copyJson}
              className="px-2.5 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md flex items-center gap-1.5 transition-colors"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy JSON'}</span>
            </button>
            <button
              onClick={downloadJson}
              className="px-2.5 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md flex items-center gap-1.5 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download</span>
            </button>
            <button
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded-md transition-colors"
              aria-label="Close modal"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Tab Controls */}
        <div className="px-4 py-2 border-b border-slate-800 bg-[#0d1424]/60 flex items-center gap-2">
          <button
            onClick={() => setActiveTab('side_by_side')}
            className={`px-3 py-1 text-xs rounded-md font-medium transition-colors ${
              activeTab === 'side_by_side'
                ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Raw vs Normalized Comparison
          </button>
          <button
            onClick={() => setActiveTab('json')}
            className={`px-3 py-1 text-xs rounded-md font-medium transition-colors ${
              activeTab === 'json'
                ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Unified JSON Schema
          </button>
          <button
            onClick={() => setActiveTab('enrichment')}
            className={`px-3 py-1 text-xs rounded-md font-medium transition-colors flex items-center gap-1.5 ${
              activeTab === 'enrichment'
                ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
            <span>Enrichment & Threat Context</span>
            {log.enrichment?.is_suspicious && (
              <span className="w-2 h-2 rounded-full bg-red-500" />
            )}
          </button>
        </div>

        {/* Content Body */}
        <div className="p-4 overflow-y-auto flex-1 space-y-4">
          {/* Suspicious threat alert banner */}
          {log.enrichment?.is_suspicious && (
            <div className="p-3 bg-red-950/40 border border-red-800/60 rounded-lg flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
              <div>
                <h4 className="text-xs font-bold text-red-200">
                  {log.enrichment.threat_indicator || 'Suspicious Security Threat Detected'}
                </h4>
                <ul className="mt-1 space-y-0.5 text-xs text-red-300">
                  {log.enrichment.suspicious_reasons.map((r, i) => (
                    <li key={i} className="flex items-center gap-1.5">
                      <span className="text-red-500" aria-hidden="true">•</span>
                      <span>{r}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {activeTab === 'side_by_side' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* Left: Original Raw Log */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-400 pb-1 border-b border-slate-800">
                  <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-slate-400" />
                    Original Unmodified Log
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">
                    Source: {log.source.type}
                  </span>
                </div>
                <div className="p-3 bg-[#080d1a] border border-slate-800 rounded-lg font-mono text-xs text-slate-300 whitespace-pre-wrap break-all leading-relaxed select-all">
                  {log.raw_log}
                </div>

                {/* Key Extracted Values */}
                <div className="mt-3 p-3 bg-slate-900/50 rounded-lg border border-slate-800 text-xs space-y-1.5">
                  <span className="text-slate-400 font-medium block mb-1">Extracted Metadata:</span>
                  <div className="grid grid-cols-2 gap-2 text-slate-300">
                    <div>
                      <span className="text-slate-500">Event Action:</span>{' '}
                      <span className="font-semibold text-white font-mono">{log.event.action}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Category:</span>{' '}
                      <span className="font-semibold text-white font-mono">{log.event.category}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Protocol:</span>{' '}
                      <span className="font-semibold text-white font-mono">{log.network.protocol || 'N/A'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">User Identity:</span>{' '}
                      <span className="font-semibold text-white font-mono">{log.user.name || 'Anonymous'}</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Right: Normalized Unified Schema */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-400 pb-1 border-b border-slate-800">
                  <span className="font-semibold text-emerald-400 flex items-center gap-1.5">
                    <FileCode className="w-3.5 h-3.5 text-emerald-400" />
                    Unified Schema (ULPF Standard)
                  </span>
                  <span className="font-mono text-[11px] text-emerald-400/80">
                    Validated ISO 8601 UTC
                  </span>
                </div>
                <div className="p-3 bg-[#080d1a] border border-emerald-950/60 rounded-lg font-mono text-xs text-emerald-300 overflow-x-auto max-h-[350px]">
                  <pre className="text-[11px]">{JSON.stringify(log, null, 2)}</pre>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'json' && (
            <div className="p-4 bg-[#080d1a] border border-slate-800 rounded-lg font-mono text-xs text-cyan-300 overflow-x-auto">
              <pre>{JSON.stringify(log, null, 2)}</pre>
            </div>
          )}

          {activeTab === 'enrichment' && (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* IP Classification Card */}
                <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-lg space-y-3">
                  <h4 className="font-bold text-white flex items-center gap-2">
                    <span>IP Address Classification (RFC 1918)</span>
                  </h4>
                  <div className="space-y-2">
                    <div className="p-2.5 bg-slate-950 rounded border border-slate-800 flex items-center justify-between">
                      <div>
                        <span className="text-slate-400 text-[11px] block">Source IP:</span>
                        <span className="font-mono text-sm text-white font-semibold">
                          {log.source.ip || 'None'}
                        </span>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[11px] font-mono capitalize ${
                        log.enrichment?.source_ip_type === 'private'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : 'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}>
                        {log.enrichment?.source_ip_type || 'unknown'}
                      </span>
                    </div>

                    <div className="p-2.5 bg-slate-950 rounded border border-slate-800 flex items-center justify-between">
                      <div>
                        <span className="text-slate-400 text-[11px] block">Destination IP:</span>
                        <span className="font-mono text-sm text-white font-semibold">
                          {log.destination.ip || 'None'}
                        </span>
                      </div>
                      <span className={`px-2 py-0.5 rounded text-[11px] font-mono capitalize ${
                        log.enrichment?.destination_ip_type === 'private'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : 'bg-amber-950 text-amber-300 border border-amber-800'
                      }`}>
                        {log.enrichment?.destination_ip_type || 'unknown'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Extraction vs Enrichment Metrics */}
                <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-lg space-y-3">
                  <h4 className="font-bold text-white">Pipeline Field Traceability</h4>
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between p-2 bg-slate-950 rounded">
                      <span className="text-slate-300">Extracted from Raw Log:</span>
                      <span className="font-mono font-bold text-blue-400">
                        {log.enrichment?.extracted_fields_count || 5} fields
                      </span>
                    </div>
                    <div className="flex items-center justify-between p-2 bg-slate-950 rounded">
                      <span className="text-slate-300">Enriched via Local Rules:</span>
                      <span className="font-mono font-bold text-cyan-400">
                        {log.enrichment?.enriched_fields_count || 4} fields
                      </span>
                    </div>
                    <div className="flex items-center justify-between p-2 bg-slate-950 rounded">
                      <span className="text-slate-300">Standardized Severity:</span>
                      <span className="font-mono font-bold text-emerald-400">
                        {log.enrichment?.standardized_severity}
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Source-specific extra fields */}
              {log.additional_fields && Object.keys(log.additional_fields).length > 0 && (
                <div className="p-4 bg-slate-900/40 border border-slate-800 rounded-lg">
                  <h4 className="font-bold text-slate-300 mb-2">Original Source Extra Fields</h4>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {Object.entries(log.additional_fields).map(([k, v]) => (
                      <div key={k} className="p-2 bg-slate-950/80 rounded border border-slate-800/80 font-mono text-[11px] truncate">
                        <span className="text-slate-500 block truncate">{k}</span>
                        <span className="text-slate-300 truncate block">{String(v)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="p-3 border-t border-slate-800 bg-[#0d1424] flex items-center justify-between text-xs text-slate-400">
          <div className="flex items-center gap-1.5">
            <span>Schema:</span>
            <span className="text-slate-200 font-mono">ULPF Normalized Security Event (ISO 8601 UTC)</span>
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-white rounded-md transition-colors"
          >
            Close Inspector
          </button>
        </div>
      </div>
    </div>
  );
};
