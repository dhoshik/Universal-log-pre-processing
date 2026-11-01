/**
 * @license
 * Configurable Parser Management & Live Regex Testing Sandbox
 * ULPF - SIH26156 NTRO
 */

import React, { useState, useEffect } from 'react';
import {
  Code2,
  Plus,
  Play,
  CheckCircle2,
  AlertCircle,
  Trash2,
  ToggleLeft,
  ToggleRight,
  HelpCircle,
  FileCode,
  Terminal,
  Save,
  Check,
  RefreshCw
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { LogFormat, LogSourceType, ParserDefinition } from '../../types/ulpf';

export const ParserManagerView: React.FC = () => {
  const [parsers, setParsers] = useState<ParserDefinition[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [showAddModal, setShowAddModal] = useState<boolean>(false);
  const [saveSuccess, setSaveSuccess] = useState<string | null>(null);

  // Form State for New/Edit Parser
  const [newParserName, setNewParserName] = useState('');
  const [newParserDesc, setNewParserDesc] = useState('');
  const [newSourceType, setNewSourceType] = useState<LogSourceType>('custom');
  const [newFormat, setNewFormat] = useState<LogFormat>('Custom_Regex');
  const [newRegexPattern, setNewRegexPattern] = useState(
    '^\\[(?<timestamp>[^\\]]+)\\]\\s+(?<source_ip>\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}):(?<source_port>\\d+)\\s+->\\s+(?<destination_ip>\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}):(?<destination_port>\\d+)\\s+(?<action>ALLOW|DENY)\\s+(?<message>.*)$'
  );
  const [mappingPairs, setMappingPairs] = useState<Array<{ from: string; to: string }>>([
    { from: 'source_ip', to: 'source_ip' },
    { from: 'source_port', to: 'source_port' },
    { from: 'destination_ip', to: 'destination_ip' },
    { from: 'destination_port', to: 'destination_port' },
    { from: 'action', to: 'action' },
    { from: 'message', to: 'message' }
  ]);

  // Sandbox Live Testing
  const [sandboxSample, setSandboxSample] = useState<string>(
    '[2026-11-01T14:22:00Z] 192.168.1.50:49210 -> 10.0.0.1:443 ALLOW TLS Handshake completed'
  );
  const [sandboxResult, setSandboxResult] = useState<any | null>(null);
  const [isTesting, setIsTesting] = useState<boolean>(false);

  const fetchParsers = async () => {
    setIsLoading(true);
    try {
      const list = await ULPF_API.getParsers();
      setParsers(list);
    } catch {
      // Fallback
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchParsers();
  }, []);

  const handleTestSandbox = async () => {
    if (!sandboxSample.trim()) return;
    setIsTesting(true);

    const mappingsObj: Record<string, string> = {};
    mappingPairs.forEach(p => {
      if (p.from.trim() && p.to.trim()) {
        mappingsObj[p.from.trim()] = p.to.trim();
      }
    });

    const tempDef: ParserDefinition = {
      id: 'sandbox-temp',
      name: newParserName || 'Sandbox Test Parser',
      description: newParserDesc || 'Testing regex rules',
      source_type: newSourceType,
      format: newFormat,
      enabled: true,
      is_custom: true,
      regex_pattern: newRegexPattern,
      field_mappings: mappingsObj,
      created_at: new Date().toISOString()
    };

    try {
      const res = await ULPF_API.testParser(sandboxSample, tempDef);
      setSandboxResult(res);
    } catch (err: any) {
      setSandboxResult({ success: false, error: err.message });
    } finally {
      setIsTesting(false);
    }
  };

  const handleSaveParser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newParserName.trim()) return;

    const mappingsObj: Record<string, string> = {};
    mappingPairs.forEach(p => {
      if (p.from.trim() && p.to.trim()) {
        mappingsObj[p.from.trim()] = p.to.trim();
      }
    });

    const parser: ParserDefinition = {
      id: `parser-custom-${Date.now().toString(36)}`,
      name: newParserName.trim(),
      description: newParserDesc.trim() || 'Custom user configured parser rule',
      source_type: newSourceType,
      format: newFormat,
      enabled: true,
      is_custom: true,
      regex_pattern: newRegexPattern,
      field_mappings: mappingsObj,
      created_at: new Date().toISOString()
    };

    try {
      await ULPF_API.saveParser(parser);
      setSaveSuccess(`Parser "${parser.name}" saved and active in log processing pipeline.`);
      setShowAddModal(false);
      fetchParsers();
      setTimeout(() => setSaveSuccess(null), 4000);
    } catch (err: any) {
      alert(`Failed to save parser: ${err.message}`);
    }
  };

  const handleToggleEnable = async (parser: ParserDefinition) => {
    const updated = { ...parser, enabled: !parser.enabled };
    await ULPF_API.saveParser(updated);
    fetchParsers();
  };

  const handleDeleteParser = async (id: string) => {
    if (confirm('Are you sure you want to delete this custom parser?')) {
      await ULPF_API.deleteParser(id);
      fetchParsers();
    }
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            Configurable Parser Management & Rule Sandbox
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Add support for proprietary or new log sources through configuration rules without modifying core engine source code.
          </p>
        </div>

        <button
          onClick={() => setShowAddModal(true)}
          className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-sm"
        >
          <Plus className="w-4 h-4" />
          <span>Add Custom Parser Rule</span>
        </button>
      </div>

      {saveSuccess && (
        <div className="p-3 bg-emerald-950/60 border border-emerald-800 rounded-lg text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{saveSuccess}</span>
        </div>
      )}

      {/* Live Parser Testing Sandbox */}
      <div className="p-4 bg-[#11192d] border border-blue-900/40 rounded-xl space-y-4">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
          <div className="flex items-center gap-2">
            <Play className="w-4 h-4 text-cyan-400" />
            <h3 className="font-bold text-white uppercase tracking-wider">
              Live Parser Testing Sandbox
            </h3>
          </div>
          <span className="text-[11px] text-slate-400">
            Verify regex extraction against sample logs before saving
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          {/* Sample Log Input & Pattern */}
          <div className="space-y-3">
            <div>
              <span className="text-slate-400 font-medium block mb-1">1. Test Sample Log Line:</span>
              <textarea
                value={sandboxSample}
                onChange={e => setSandboxSample(e.target.value)}
                rows={3}
                placeholder="Paste test log line here..."
                className="w-full p-2.5 bg-[#090d18] border border-slate-800 rounded-lg font-mono text-xs text-slate-200 focus:outline-hidden focus:border-blue-500"
              />
            </div>

            <div>
              <span className="text-slate-400 font-medium block mb-1">
                2. Extraction Regex Pattern (with named groups):
              </span>
              <input
                type="text"
                value={newRegexPattern}
                onChange={e => setNewRegexPattern(e.target.value)}
                placeholder="^(?<timestamp>.*) (?<source_ip>.*)..."
                className="w-full p-2 bg-[#090d18] border border-slate-800 rounded font-mono text-xs text-cyan-300 focus:outline-hidden focus:border-blue-500"
              />
            </div>

            <button
              onClick={handleTestSandbox}
              disabled={isTesting || !sandboxSample.trim() || !newRegexPattern.trim()}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold flex items-center gap-2 transition-colors disabled:opacity-50"
            >
              <Play className={`w-3.5 h-3.5 ${isTesting ? 'animate-spin' : ''}`} />
              <span>{isTesting ? 'Evaluating Pattern...' : 'Test Regex Pattern on Sample'}</span>
            </button>
          </div>

          {/* Sandbox Test Result Output */}
          <div className="p-3 bg-[#090d18] border border-slate-800 rounded-lg flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between pb-1.5 mb-2 border-b border-slate-800">
                <span className="text-[11px] font-bold text-slate-300">Sandbox Extraction Output</span>
                {sandboxResult && (
                  <span className={`px-2 py-0.5 rounded text-[10px] font-mono ${
                    sandboxResult.matched_count > 0
                      ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                      : 'bg-red-950 text-red-400 border border-red-800'
                  }`}>
                    {sandboxResult.matched_count > 0 ? 'Pattern Matched' : 'No Match'}
                  </span>
                )}
              </div>

              {!sandboxResult ? (
                <div className="py-8 text-center text-slate-500 text-xs">
                  Click "Test Regex Pattern on Sample" to inspect live capture groups.
                </div>
              ) : (
                <div className="space-y-2 overflow-y-auto max-h-[160px]">
                  {sandboxResult.results?.map((r: any, idx: number) => (
                    <div key={idx} className="space-y-1">
                      {r.success ? (
                        <div className="space-y-1 text-emerald-300 font-mono text-[11px]">
                          <span className="text-slate-400 block text-[10px]">Extracted Named Fields:</span>
                          <pre className="p-2 bg-slate-950 rounded border border-slate-800 text-[10px]">
                            {JSON.stringify(r.extracted, null, 2)}
                          </pre>
                        </div>
                      ) : (
                        <div className="p-2 bg-red-950/40 border border-red-800 rounded text-red-300 text-xs">
                          {r.error}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <p className="text-[10px] text-slate-500 pt-2 border-t border-slate-800/80">
              ULPF isolates parser execution in a secure sandbox preventing infinite regex backtracking.
            </p>
          </div>
        </div>
      </div>

      {/* Parser Configuration List Table */}
      <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
          <h3 className="font-bold text-white uppercase tracking-wider">
            Active Parser Definitions ({parsers.length})
          </h3>
          <span className="text-slate-400 font-mono text-[11px]">
            {parsers.filter(p => p.enabled).length} Enabled
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px]">
                <th className="pb-2 font-medium">Parser Name</th>
                <th className="pb-2 font-medium">Target Source</th>
                <th className="pb-2 font-medium">Format</th>
                <th className="pb-2 font-medium">Type</th>
                <th className="pb-2 font-medium">Status</th>
                <th className="pb-2 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-xs">
              {parsers.map(p => (
                <tr key={p.id} className="hover:bg-slate-900/40 transition-colors">
                  <td className="py-2.5">
                    <span className="font-semibold text-white block">{p.name}</span>
                    <span className="text-[11px] text-slate-400 font-sans">{p.description}</span>
                  </td>
                  <td className="py-2.5 text-slate-300 capitalize">
                    {p.source_type.replace('_', ' ')}
                  </td>
                  <td className="py-2.5 text-cyan-400">{p.format}</td>
                  <td className="py-2.5">
                    <span className={`px-2 py-0.5 rounded text-[10px] ${
                      p.is_custom
                        ? 'bg-purple-950 text-purple-300 border border-purple-800'
                        : 'bg-slate-900 text-slate-400 border border-slate-800'
                    }`}>
                      {p.is_custom ? 'Custom Config' : 'Core Built-in'}
                    </span>
                  </td>
                  <td className="py-2.5">
                    <button
                      onClick={() => handleToggleEnable(p)}
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold flex items-center gap-1 ${
                        p.enabled
                          ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                          : 'bg-slate-900 text-slate-500 border border-slate-800'
                      }`}
                    >
                      {p.enabled ? <CheckCircle2 className="w-3 h-3" /> : <ToggleLeft className="w-3 h-3" />}
                      <span>{p.enabled ? 'ENABLED' : 'DISABLED'}</span>
                    </button>
                  </td>
                  <td className="py-2.5 text-right">
                    {p.is_custom && (
                      <button
                        onClick={() => handleDeleteParser(p.id)}
                        className="p-1.5 text-red-400 hover:text-red-300 hover:bg-red-950/40 rounded transition-colors"
                        title="Delete parser"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add Custom Parser Modal */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-[#10172a] border border-slate-700 rounded-xl w-full max-w-2xl max-h-[90vh] overflow-y-auto p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Code2 className="w-4 h-4 text-blue-400" />
                <span>Create New Custom Parser Configuration</span>
              </h3>
              <button
                onClick={() => setShowAddModal(false)}
                className="text-slate-400 hover:text-white"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleSaveParser} className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-slate-300 block mb-1 font-medium">Parser Name:</label>
                  <input
                    type="text"
                    required
                    value={newParserName}
                    onChange={e => setNewParserName(e.target.value)}
                    placeholder="e.g. Fortinet UTM Firewall Rule"
                    className="w-full p-2 bg-slate-900 border border-slate-700 rounded text-slate-200"
                  />
                </div>
                <div>
                  <label className="text-slate-300 block mb-1 font-medium">Source Type:</label>
                  <select
                    value={newSourceType}
                    onChange={e => setNewSourceType(e.target.value as any)}
                    className="w-full p-2 bg-slate-900 border border-slate-700 rounded text-slate-200"
                  >
                    <option value="firewall">Firewall</option>
                    <option value="linux_auth">Linux Auth</option>
                    <option value="windows_event">Windows Event</option>
                    <option value="apache_access">Apache Access</option>
                    <option value="nginx_access">Nginx Access</option>
                    <option value="syslog">Syslog</option>
                    <option value="json_app">JSON Application</option>
                    <option value="custom">Custom Proprietary Source</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-slate-300 block mb-1 font-medium">Description:</label>
                <input
                  type="text"
                  value={newParserDesc}
                  onChange={e => setNewParserDesc(e.target.value)}
                  placeholder="e.g. Extracts connection records from proprietary edge sensor"
                  className="w-full p-2 bg-slate-900 border border-slate-700 rounded text-slate-200"
                />
              </div>

              <div>
                <label className="text-slate-300 block mb-1 font-medium">
                  Regex Pattern (Use named groups like <code className="text-cyan-400">?&lt;source_ip&gt;</code>):
                </label>
                <textarea
                  required
                  rows={3}
                  value={newRegexPattern}
                  onChange={e => setNewRegexPattern(e.target.value)}
                  className="w-full p-2 bg-slate-900 border border-slate-700 rounded font-mono text-xs text-cyan-300"
                />
              </div>

              {/* Field Mappings */}
              <div className="space-y-2">
                <span className="text-slate-300 block font-medium">
                  Field Mappings to Unified Schema:
                </span>
                <div className="space-y-1.5 max-h-36 overflow-y-auto">
                  {mappingPairs.map((pair, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <input
                        type="text"
                        value={pair.from}
                        onChange={e => {
                          const updated = [...mappingPairs];
                          updated[idx].from = e.target.value;
                          setMappingPairs(updated);
                        }}
                        placeholder="Captured Group Key"
                        className="flex-1 p-1.5 bg-slate-900 border border-slate-700 rounded font-mono text-xs text-slate-200"
                      />
                      <span className="text-slate-500 font-mono">→</span>
                      <select
                        value={pair.to}
                        onChange={e => {
                          const updated = [...mappingPairs];
                          updated[idx].to = e.target.value;
                          setMappingPairs(updated);
                        }}
                        className="flex-1 p-1.5 bg-slate-900 border border-slate-700 rounded font-mono text-xs text-slate-200"
                      >
                        <option value="source_ip">source_ip</option>
                        <option value="source_port">source_port</option>
                        <option value="destination_ip">destination_ip</option>
                        <option value="destination_port">destination_port</option>
                        <option value="protocol">protocol</option>
                        <option value="action">action</option>
                        <option value="severity">severity</option>
                        <option value="username">username</option>
                        <option value="timestamp">timestamp</option>
                        <option value="message">message</option>
                        <option value="event_id">event_id</option>
                      </select>
                      <button
                        type="button"
                        onClick={() => setMappingPairs(mappingPairs.filter((_, i) => i !== idx))}
                        className="text-red-400 hover:text-red-300 px-2"
                      >
                        ✕
                      </button>
                    </div>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => setMappingPairs([...mappingPairs, { from: '', to: 'message' }])}
                  className="text-xs text-blue-400 hover:text-blue-300 font-medium"
                >
                  + Add Another Mapping
                </button>
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowAddModal(false)}
                  className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold flex items-center gap-1.5"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>Save Parser Configuration</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
