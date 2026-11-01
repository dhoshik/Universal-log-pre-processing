/**
 * @license
 * Sample Log Library View for SIH 2026 Evaluation
 * ULPF - SIH26156 NTRO
 */

import React, { useState } from 'react';
import {
  FileText,
  Sparkles,
  Copy,
  Check,
  Play,
  ArrowRight,
  ShieldAlert,
  Server,
  Lock,
  Flame,
  Layers,
  CheckCircle2,
  Cpu
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { SampleDataset } from '../../engine/samples';

interface SampleLibraryViewProps {
  onSuccess: (result: any) => void;
  onNavigate: (tabId: string) => void;
}

export const SampleLibraryView: React.FC<SampleLibraryViewProps> = ({
  onSuccess,
  onNavigate
}) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [ingestingId, setIngestingId] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const sampleDatasets = ULPF_API.getSampleDatasets();

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleIngestSingle = async (sample: SampleDataset) => {
    setIngestingId(sample.id);
    setStatusMsg(`Ingesting & Normalizing ${sample.title}...`);
    try {
      const res = await ULPF_API.uploadLogs(sample.sampleText, {
        fileName: `${sample.id}.log`,
        formatOverride: sample.format,
        sourceTypeOverride: sample.sourceType
      });
      setStatusMsg(`Successfully ingested ${res.totalRecords} records from ${sample.title}!`);
      onSuccess(res);
      setTimeout(() => {
        setStatusMsg(null);
        onNavigate('results');
      }, 1200);
    } catch (err: any) {
      alert(`Ingestion failed: ${err.message}`);
      setStatusMsg(null);
    } finally {
      setIngestingId(null);
    }
  };

  const handleIngestAll = async () => {
    setIngestingId('all');
    setStatusMsg('Ingesting all sample datasets across 10 security formats simultaneously...');
    try {
      await ULPF_API.loadSamples('all');
      setStatusMsg('Complete sample suite ingested successfully!');
      onSuccess(null);
      setTimeout(() => {
        setStatusMsg(null);
        onNavigate('dashboard');
      }, 1200);
    } catch (err: any) {
      alert(`Ingestion failed: ${err.message}`);
      setStatusMsg(null);
    } finally {
      setIngestingId(null);
    }
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold text-white tracking-tight">
              Sample Log Library for SIH 2026 Evaluation
            </h1>
            <span className="text-xs px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800 font-mono">
              Ready-to-Test Datasets
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Pre-configured realistic logs for Apache, Linux, Windows, Cisco ASA Firewall, Syslog, CEF, and LEEF so evaluators can test the pipeline instantly.
          </p>
        </div>

        <button
          onClick={handleIngestAll}
          disabled={ingestingId !== null}
          className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-semibold flex items-center gap-2 shadow-lg shadow-blue-600/20 transition-all disabled:opacity-50"
        >
          <Sparkles className="w-4 h-4 text-cyan-300" />
          <span>Ingest Entire Sample Suite (All Formats)</span>
        </button>
      </div>

      {statusMsg && (
        <div className="p-3 bg-blue-950/60 border border-blue-800 rounded-lg text-xs text-blue-200 flex items-center gap-2">
          <Cpu className="w-4 h-4 text-cyan-400 animate-spin shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Grid of Samples */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {sampleDatasets.map(sample => {
          const isCopied = copiedId === sample.id;
          const isIngesting = ingestingId === sample.id;

          return (
            <div
              key={sample.id}
              className="p-4 bg-[#11192d] border border-slate-800 rounded-xl hover:border-slate-700 transition-all flex flex-col justify-between space-y-3"
            >
              <div>
                <div className="flex items-center justify-between pb-2 border-b border-slate-800/80 mb-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-white">{sample.title}</span>
                  </div>
                  <div className="flex items-center gap-1.5 font-mono text-[10px]">
                    <span className="px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800">
                      {sample.format}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800 capitalize">
                      {sample.sourceType.replace('_', ' ')}
                    </span>
                  </div>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed mb-3">
                  {sample.description}
                </p>

                {/* Raw Snippet Box */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono">
                    <span>Sample Content Preview ({sample.recordCount} entries):</span>
                    <button
                      onClick={() => handleCopy(sample.id, sample.sampleText)}
                      className="text-slate-400 hover:text-white flex items-center gap-1"
                    >
                      {isCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>{isCopied ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <div className="p-2.5 bg-[#080d1a] border border-slate-800/80 rounded font-mono text-[11px] text-slate-400 max-h-24 overflow-y-auto whitespace-pre-wrap select-all">
                    {sample.sampleText}
                  </div>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs">
                <span className="text-[11px] text-slate-500 font-mono">
                  {sample.recordCount} records
                </span>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleCopy(sample.id, sample.sampleText)}
                    className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 rounded text-xs flex items-center gap-1"
                  >
                    {isCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{isCopied ? 'Copied' : 'Copy Text'}</span>
                  </button>

                  <button
                    onClick={() => handleIngestSingle(sample)}
                    disabled={isIngesting || ingestingId !== null}
                    className="px-3 py-1 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-sm disabled:opacity-50"
                  >
                    <Play className={`w-3.5 h-3.5 ${isIngesting ? 'animate-spin' : ''}`} />
                    <span>{isIngesting ? 'Processing...' : 'Ingest & Normalize'}</span>
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
