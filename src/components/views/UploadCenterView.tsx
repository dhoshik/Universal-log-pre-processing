/**
 * @license
 * Log Upload Center View
 * ULPF - SIH26156 NTRO
 */

import React, { useState, useRef } from 'react';
import {
  UploadCloud,
  FileText,
  FileCheck2,
  AlertCircle,
  Sparkles,
  Terminal,
  Layers,
  ArrowRight,
  CheckCircle2,
  Cpu,
  FileCode
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { LogFormat, LogSourceType } from '../../types/ulpf';
import { SampleDataset } from '../../engine/samples';

interface UploadCenterViewProps {
  onSuccess: (result: any) => void;
  onNavigate: (tabId: string) => void;
}

export const UploadCenterView: React.FC<UploadCenterViewProps> = ({
  onSuccess,
  onNavigate
}) => {
  const [activeTab, setActiveTab] = useState<'upload' | 'paste' | 'samples'>('upload');
  const [rawText, setRawText] = useState('');
  const [fileName, setFileName] = useState('pasted_logs.log');
  const [isProcessing, setIsProcessing] = useState(false);
  const [progress, setProgress] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<any | null>(null);

  // Overrides
  const [formatOverride, setFormatOverride] = useState<LogFormat | 'Unknown'>('Unknown');
  const [sourceOverride, setSourceOverride] = useState<LogSourceType | 'unknown'>('unknown');

  const fileInputRef = useRef<HTMLInputElement>(null);
  const [isDragging, setIsDragging] = useState(false);

  const sampleDatasets = ULPF_API.getSampleDatasets();

  const handleFileUpload = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setErrorMsg(null);
    setIsProcessing(true);
    setProgress(15);

    try {
      for (let i = 0; i < files.length; i++) {
        const file = files[i];
        setProgress(30 + Math.round((i / files.length) * 40));
        const text = await file.text();

        const res = await ULPF_API.uploadLogs(text, {
          fileName: file.name,
          formatOverride: formatOverride !== 'Unknown' ? formatOverride : undefined,
          sourceTypeOverride: sourceOverride !== 'unknown' ? sourceOverride : undefined,
          fileSizeBytes: file.size
        });

        setLastResult(res);
        onSuccess(res);
      }
      setProgress(100);
    } catch (err: any) {
      setErrorMsg(err.message || 'Error uploading file');
    } finally {
      setIsProcessing(false);
    }
  };

  const handlePasteSubmit = async () => {
    if (!rawText.trim()) {
      setErrorMsg('Please paste raw log records into the input area.');
      return;
    }
    setErrorMsg(null);
    setIsProcessing(true);
    setProgress(40);

    try {
      const res = await ULPF_API.uploadLogs(rawText, {
        fileName: fileName || 'manual_entry.log',
        formatOverride: formatOverride !== 'Unknown' ? formatOverride : undefined,
        sourceTypeOverride: sourceOverride !== 'unknown' ? sourceOverride : undefined
      });
      setProgress(100);
      setLastResult(res);
      onSuccess(res);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to process pasted logs');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleLoadSingleSample = async (sample: SampleDataset) => {
    setErrorMsg(null);
    setIsProcessing(true);
    setProgress(50);
    try {
      const res = await ULPF_API.uploadLogs(sample.sampleText, {
        fileName: `${sample.id}.log`,
        formatOverride: sample.format,
        sourceTypeOverride: sample.sourceType
      });
      setProgress(100);
      setLastResult(res);
      onSuccess(res);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load sample dataset');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleLoadAllSamples = async () => {
    setErrorMsg(null);
    setIsProcessing(true);
    setProgress(20);
    try {
      await ULPF_API.loadSamples('all');
      setProgress(100);
      onSuccess(null);
      onNavigate('dashboard');
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load sample suite');
    } finally {
      setIsProcessing(false);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Header */}
      <div className="pb-2 border-b border-slate-800">
        <h1 className="text-lg font-bold text-white tracking-tight">
          Universal Log Ingestion Center
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Upload heterogeneous log files or raw streams. The engine automatically detects formatting signatures, parses fields, normalizes into the ULPF standard, and enriches security contexts.
        </p>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-2">
        <button
          onClick={() => setActiveTab('upload')}
          className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors ${
            activeTab === 'upload'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
          }`}
        >
          <UploadCloud className="w-4 h-4" />
          <span>Upload File (Drag & Drop)</span>
        </button>
        <button
          onClick={() => setActiveTab('paste')}
          className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors ${
            activeTab === 'paste'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
          }`}
        >
          <Terminal className="w-4 h-4" />
          <span>Paste Raw Text / NDJSON</span>
        </button>
        <button
          onClick={() => setActiveTab('samples')}
          className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors ${
            activeTab === 'samples'
              ? 'bg-blue-600 text-white shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
          }`}
        >
          <Sparkles className="w-4 h-4 text-cyan-300" />
          <span>1-Click Sample Test Logs (10 Formats)</span>
        </button>
      </div>

      {/* Error alert */}
      {errorMsg && (
        <div className="p-3 bg-red-950/50 border border-red-800 rounded-lg text-xs text-red-300 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Optional Manual Overrides */}
      <div className="p-3 bg-[#11192d] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="flex items-center gap-2 text-slate-300">
          <Cpu className="w-4 h-4 text-cyan-400" />
          <span className="font-medium">Automatic Detection Policy:</span>
          <span className="text-slate-400">
            Auto-detection runs by default. Select overrides below only if dealing with highly ambiguous streams.
          </span>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5">
            <label htmlFor="format-override-select" className="text-slate-400 text-[11px]">Format Override:</label>
            <select
              id="format-override-select"
              aria-label="Format Override"
              value={formatOverride}
              onChange={e => setFormatOverride(e.target.value as any)}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden focus:border-blue-500"
            >
              <option value="Unknown">Auto-Detect (Recommended)</option>
              <option value="CEF">ArcSight CEF</option>
              <option value="LEEF">IBM QRadar LEEF</option>
              <option value="Firewall_ASA">Cisco ASA Firewall</option>
              <option value="Linux_Auth">Linux Auth (sshd/pam)</option>
              <option value="Combined_Log_Format">Nginx/Apache CLF</option>
              <option value="Windows_Event">Windows Event Log</option>
              <option value="Syslog_RFC5424">Syslog RFC 5424</option>
              <option value="Syslog_RFC3164">Syslog RFC 3164</option>
              <option value="JSON">Structured JSON / NDJSON</option>
              <option value="CSV">Delimited CSV Matrix</option>
            </select>
          </div>
          <div className="flex items-center gap-1.5">
            <label htmlFor="source-override-select" className="text-slate-400 text-[11px]">Source Override:</label>
            <select
              id="source-override-select"
              aria-label="Source Override"
              value={sourceOverride}
              onChange={e => setSourceOverride(e.target.value as any)}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden focus:border-blue-500"
            >
              <option value="unknown">Auto-Identify</option>
              <option value="firewall">Firewall</option>
              <option value="linux_auth">Linux Auth</option>
              <option value="windows_event">Windows Event</option>
              <option value="apache_access">Apache Web</option>
              <option value="nginx_access">Nginx Web</option>
              <option value="syslog">Syslog</option>
              <option value="cef">CEF Device</option>
              <option value="leef">LEEF SIEM</option>
              <option value="json_app">JSON Application</option>
              <option value="csv_firewall">CSV Network</option>
            </select>
          </div>
        </div>
      </div>

      {/* Tab 1: Drag & Drop File Upload */}
      {activeTab === 'upload' && (
        <div className="space-y-4">
          <div
            onDragOver={e => { e.preventDefault(); setIsDragging(true); }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={e => {
              e.preventDefault();
              setIsDragging(false);
              handleFileUpload(e.dataTransfer.files);
            }}
            onClick={() => fileInputRef.current?.click()}
            className={`p-10 border-2 border-dashed rounded-xl flex flex-col items-center justify-center text-center cursor-pointer transition-all ${
              isDragging
                ? 'border-blue-500 bg-blue-600/10'
                : 'border-slate-800 bg-[#11192d] hover:border-slate-700 hover:bg-[#131c31]'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              multiple
              accept=".log,.txt,.json,.csv,.xml,.cef,.leef"
              className="hidden"
              onChange={e => handleFileUpload(e.target.files)}
            />
            <div className="w-14 h-14 rounded-full bg-blue-600/10 border border-blue-500/20 text-blue-400 flex items-center justify-center mb-3">
              <UploadCloud className="w-7 h-7" />
            </div>
            <h3 className="text-sm font-bold text-white mb-1">
              Choose files or drag & drop here
            </h3>
            <p className="text-xs text-slate-400 max-w-sm mb-3">
              Supports .log, .txt, .json, .csv, .xml, .cef, .leef up to 20MB per batch. Content is safely parsed and never executed.
            </p>
            <button
              type="button"
              className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md text-xs font-medium transition-colors"
            >
              Browse Local Files
            </button>
          </div>
        </div>
      )}

      {/* Tab 2: Paste Raw Text */}
      {activeTab === 'paste' && (
        <div className="space-y-4 bg-[#11192d] p-5 border border-slate-800 rounded-xl">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-300 font-medium">Raw Log Buffer</span>
            <input
              type="text"
              value={fileName}
              onChange={e => setFileName(e.target.value)}
              placeholder="session_log.log"
              className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-slate-200 font-mono text-xs w-48"
            />
          </div>
          <textarea
            value={rawText}
            onChange={e => setRawText(e.target.value)}
            rows={10}
            placeholder={`Paste log entries here. Example:\n%ASA-4-106023: Deny tcp src outside:198.51.100.23/49152 dst inside:192.168.1.100/443\nNov  1 04:22:19 server-01 sshd[28491]: Failed password for root from 192.168.1.150 port 52314 ssh2\nCEF:0|CheckPoint|VPN-1|9.0|drop|Drop Packet|High|src=198.51.100.77 dst=10.0.0.25`}
            className="w-full bg-[#090d18] border border-slate-800 rounded-lg p-3 font-mono text-xs text-slate-200 focus:outline-hidden focus:border-blue-500 placeholder:text-slate-600"
          />
          <div className="flex justify-end gap-2">
            <button
              onClick={() => setRawText('')}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs"
            >
              Clear Buffer
            </button>
            <button
              onClick={handlePasteSubmit}
              disabled={isProcessing || !rawText.trim()}
              className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold flex items-center gap-1.5 disabled:opacity-50"
            >
              <Cpu className="w-4 h-4" />
              <span>Parse & Normalize Buffer</span>
            </button>
          </div>
        </div>
      )}

      {/* Tab 3: 1-Click Sample Datasets */}
      {activeTab === 'samples' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between p-3 bg-blue-950/30 border border-blue-800/40 rounded-lg text-xs">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <span className="text-slate-200 font-medium">
                Test the framework against production-grade log samples across all 10 formats.
              </span>
            </div>
            <button
              onClick={handleLoadAllSamples}
              disabled={isProcessing}
              className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold flex items-center gap-1.5 transition-colors disabled:opacity-50"
            >
              <span>Load All Sample Formats at Once</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {sampleDatasets.map(sample => (
              <div
                key={sample.id}
                className="p-3.5 bg-[#11192d] border border-slate-800 rounded-lg hover:border-slate-700 transition-all flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="text-xs font-bold text-white">{sample.title}</span>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-400">
                      {sample.format}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 mb-2 leading-relaxed">
                    {sample.description}
                  </p>
                  <div className="p-2 bg-[#090d18] rounded border border-slate-800/80 font-mono text-[10px] text-slate-400 truncate mb-3">
                    {sample.sampleText.split('\n')[0]}
                  </div>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs">
                  <span className="text-[11px] text-slate-500 font-mono">
                    {sample.recordCount} sample entries
                  </span>
                  <button
                    onClick={() => handleLoadSingleSample(sample)}
                    disabled={isProcessing}
                    className="px-2.5 py-1 bg-slate-800 hover:bg-blue-600 hover:text-white text-slate-200 border border-slate-700 rounded text-xs font-medium transition-colors"
                  >
                    Test Ingest
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Processing Progress Bar */}
      {isProcessing && (
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-lg space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-300 font-medium flex items-center gap-2">
              <Cpu className="w-4 h-4 text-blue-400 animate-spin" />
              <span>Processing pipeline executing: format detection → parsing → normalization → enrichment...</span>
            </span>
            <span className="text-cyan-400 font-mono font-bold">{progress}%</span>
          </div>
          <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
            <div
              style={{ width: `${progress}%` }}
              className="h-full bg-blue-500 transition-all duration-200"
            />
          </div>
        </div>
      )}

      {/* Immediate Pipeline Result Card */}
      {lastResult && (
        <div className="p-4 bg-emerald-950/20 border border-emerald-800/40 rounded-xl space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-emerald-800/30">
            <div className="flex items-center gap-2 text-emerald-300">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider">
                Batch Successfully Ingested & Normalized
              </h3>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => onNavigate('normalizer')}
                className="text-xs text-emerald-400 hover:text-emerald-300 underline font-medium"
              >
                View in Unified Schema Normalizer
              </button>
              <span className="text-slate-600">·</span>
              <button
                onClick={() => onNavigate('explorer')}
                className="text-xs text-blue-400 hover:text-blue-300 underline font-medium"
              >
                Search in Log Explorer
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
            <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-400 block text-[10px]">Detected Format:</span>
              <span className="font-mono font-bold text-cyan-400">
                {lastResult.detection?.detected_format} ({lastResult.detection?.confidence}%)
              </span>
            </div>
            <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-400 block text-[10px]">Identified Source:</span>
              <span className="font-mono font-bold text-slate-200 capitalize">
                {lastResult.detection?.detected_source?.replace('_', ' ')}
              </span>
            </div>
            <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-400 block text-[10px]">Successfully Parsed:</span>
              <span className="font-mono font-bold text-emerald-400">
                {lastResult.parsedRecords} / {lastResult.totalRecords}
              </span>
            </div>
            <div className="p-2.5 bg-slate-900/60 rounded border border-slate-800">
              <span className="text-slate-400 block text-[10px]">Failed Parsing:</span>
              <span className="font-mono font-bold text-red-400">
                {lastResult.failedRecords} records
              </span>
            </div>
          </div>

          <p className="text-xs text-slate-300 leading-relaxed">
            <span className="font-medium text-slate-400">Reason for Detection:</span> {lastResult.detection?.reason}
          </p>
        </div>
      )}
    </div>
  );
};
