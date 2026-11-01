/**
 * @license
 * System Settings, Architecture & About View
 * ULPF - SIH26156 NTRO
 */

import React, { useState } from 'react';
import {
  Settings,
  Shield,
  Layers,
  FileCode,
  Database,
  Trash2,
  RefreshCw,
  Cpu,
  CheckCircle2,
  ExternalLink,
  Lock,
  Sparkles
} from 'lucide-react';
import { ULPF_API } from '../../services/api';

export const SettingsView: React.FC<{ onRefresh: () => void }> = ({ onRefresh }) => {
  const [retentionDays, setRetentionDays] = useState<number>(90);
  const [defaultExportFormat, setDefaultExportFormat] = useState<'json' | 'csv'>('json');
  const [isResetting, setIsResetting] = useState<boolean>(false);
  const [resetMessage, setResetMessage] = useState<string | null>(null);

  const handleReset = async () => {
    if (confirm('Are you sure you want to clear all stored logs and reset ULPF to default factory state?')) {
      setIsResetting(true);
      try {
        await ULPF_API.resetDatabase();
        setResetMessage('Database successfully reset to pristine state.');
        onRefresh();
        setTimeout(() => setResetMessage(null), 4000);
      } catch (err: any) {
        alert(`Failed to reset: ${err.message}`);
      } finally {
        setIsResetting(false);
      }
    }
  };

  const handleSeedSamples = async () => {
    setIsResetting(true);
    try {
      await ULPF_API.loadSamples('all');
      setResetMessage('Sample log suite loaded successfully.');
      onRefresh();
      setTimeout(() => setResetMessage(null), 4000);
    } finally {
      setIsResetting(false);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Header */}
      <div className="pb-2 border-b border-slate-800">
        <h1 className="text-lg font-bold text-white tracking-tight">
          System Configuration & Framework Architecture
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          ULPF Platform parameters, Unified Security Schema specifications, and project metadata for NTRO SIH 2026.
        </p>
      </div>

      {resetMessage && (
        <div className="p-3 bg-emerald-950/60 border border-emerald-800 rounded-lg text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{resetMessage}</span>
        </div>
      )}

      {/* About ULPF / SIH 2026 Card */}
      <div className="p-5 bg-[#11192d] border border-blue-900/40 rounded-xl space-y-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-white">
              UNIVERSAL LOG PRE-PROCESSING FRAMEWORK (ULPF)
            </h3>
            <p className="text-xs text-slate-400">
              National Technical Research Organisation (NTRO) · Smart India Hackathon 2026
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs pt-2 border-t border-slate-800">
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Problem Statement ID</span>
            <span className="font-mono font-bold text-white">SIH26156</span>
          </div>
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Organization</span>
            <span className="font-mono font-bold text-blue-400">NTRO</span>
          </div>
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Domain</span>
            <span className="font-mono font-bold text-cyan-400">Blockchain & Cyber</span>
          </div>
          <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
            <span className="text-slate-500 block text-[10px]">Framework Version</span>
            <span className="font-mono font-bold text-emerald-400">v1.0.0-PROD</span>
          </div>
        </div>

        <p className="text-xs text-slate-300 leading-relaxed">
          ULPF solves the challenge of processing security logs from disparate systems (firewalls, Linux, Windows, cloud microservices, and network appliances). Instead of requiring engineers to rewrite parsers for each vendor format, ULPF automates signature detection, normalizes diverse syntax into a unified schema, and provides a configuration-driven parser manager for seamless extensibility.
        </p>
      </div>

      {/* Processing Pipeline Flow Diagram */}
      <div className="p-5 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider">
          Processing Pipeline Architecture
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
          {[
            { step: '01', title: 'Input & Validation', desc: 'Size & file sanitization' },
            { step: '02', title: 'Format Detection', desc: 'Heuristic pattern matching' },
            { step: '03', title: 'Modular Parsing', desc: 'CEF/LEEF/Syslog/Regex' },
            { step: '04', title: 'Normalization', desc: 'Unified JSON security schema' },
            { step: '05', title: 'Schema Invariants', desc: 'ISO 8601 UTC validation' },
            { step: '06', title: 'Context Enrichment', desc: 'RFC 1918 & threat indicators' },
            { step: '07', title: 'Storage Repository', desc: 'SQLite / JSON file store' },
            { step: '08', title: 'Analytics & Export', desc: 'SOC telemetry & reporting' }
          ].map(s => (
            <div key={s.step} className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-blue-400 font-mono text-[10px] font-bold block">{s.step}</span>
              <span className="font-semibold text-white block mt-0.5">{s.title}</span>
              <span className="text-[10px] text-slate-400 block mt-0.5">{s.desc}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Application & Storage Preferences */}
      <div className="p-5 bg-[#11192d] border border-slate-800 rounded-xl space-y-4">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider pb-2 border-b border-slate-800">
          Storage & Export Preferences
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="text-slate-300 block mb-1 font-medium">Data Retention Period (Days):</label>
            <input
              type="number"
              min={7}
              max={365}
              value={retentionDays}
              onChange={e => setRetentionDays(parseInt(e.target.value, 10))}
              className="w-full p-2 bg-slate-900 border border-slate-700 rounded text-slate-200 font-mono"
            />
            <span className="text-[10px] text-slate-500 mt-1 block">
              Logs older than the retention threshold are automatically pruned during compaction.
            </span>
          </div>

          <div>
            <label className="text-slate-300 block mb-1 font-medium">Default Export Standard:</label>
            <select
              value={defaultExportFormat}
              onChange={e => setDefaultExportFormat(e.target.value as any)}
              className="w-full p-2 bg-slate-900 border border-slate-700 rounded text-slate-200"
            >
              <option value="json">Normalized JSON (Strict ULPF Schema)</option>
              <option value="csv">Delimited CSV Matrix (Spreadsheet)</option>
            </select>
            <span className="text-[10px] text-slate-500 mt-1 block">
              Preferred format when exporting batch summaries and SOC incident reports.
            </span>
          </div>
        </div>
      </div>

      {/* Database Maintenance & Actions */}
      <div className="p-5 bg-[#11192d] border border-slate-800 rounded-xl space-y-4">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">
              Database Maintenance & Reset Controls
            </h3>
          </div>
          <span className="text-[11px] text-slate-400 font-mono">
            SQLite / JSON Repository Interface
          </span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="max-w-md">
            <span className="text-slate-300 font-medium block">Reset Application Database</span>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Clears all ingested log entries, upload history, and resets custom parsers back to factory defaults.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleSeedSamples}
              disabled={isResetting}
              className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold flex items-center gap-1.5 transition-colors disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>Load Full Sample Suite</span>
            </button>
            <button
              onClick={handleReset}
              disabled={isResetting}
              className="px-3 py-1.5 bg-red-950/60 hover:bg-red-900 text-red-300 border border-red-800 rounded text-xs font-semibold flex items-center gap-1.5 transition-colors disabled:opacity-50"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Reset Repository</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
