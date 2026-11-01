/**
 * @license
 * Automatic Log Format Detection Workbench View
 * ULPF - SIH26156 NTRO
 */

import React, { useState } from 'react';
import {
  Cpu,
  Search,
  CheckCircle2,
  AlertCircle,
  HelpCircle,
  ArrowRight,
  ShieldAlert,
  Sparkles,
  Layers,
  Code
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { DetectionResult } from '../../types/ulpf';

export const DetectionView: React.FC<{ onNavigate: (tabId: string) => void }> = ({ onNavigate }) => {
  const [testInput, setTestInput] = useState<string>(
    'CEF:0|CheckPoint|VPN-1 & FireWall-1|9.0|drop|Drop Packet|High|src=198.51.100.77 dst=10.0.0.25 spt=49812 dpt=22 proto=TCP act=drop msg=Firewall rule #14 blocked unauthorized SSH'
  );
  const [detectionResult, setDetectionResult] = useState<DetectionResult | null>(null);
  const [isDetecting, setIsDetecting] = useState<boolean>(false);

  const runDetection = async (text: string) => {
    setIsDetecting(true);
    try {
      const res = await ULPF_API.detectFormat(text);
      setDetectionResult(res);
    } catch {
      // Fallback
    } finally {
      setIsDetecting(false);
    }
  };

  const samplePresets = [
    {
      label: 'ArcSight CEF',
      text: 'CEF:0|PaloAltoNetworks|PAN-OS|10.2.0|threat|Vulnerability Exploit Detected|Critical|src=203.0.113.44 dst=192.168.1.200 spt=58912 dpt=80 proto=TCP act=alert'
    },
    {
      label: 'IBM QRadar LEEF',
      text: 'LEEF:1.0|Fortinet|FortiGate|6.4.2|32001|src=198.51.100.99\tdst=10.0.0.12\tsrcPort=52110\tdstPort=3389\tproto=TCP\taction=deny\tmsg=RDP brute force attack blocked'
    },
    {
      label: 'Cisco ASA Firewall',
      text: '%ASA-4-106023: Deny tcp src outside:198.51.100.23/49152 dst inside:192.168.1.100/443 by access-group "OUTSIDE-IN"'
    },
    {
      label: 'Linux SSH Auth',
      text: 'Nov  1 04:22:19 bastion-01 sshd[28491]: Failed password for root from 192.168.1.150 port 52314 ssh2'
    },
    {
      label: 'Nginx Combined Log',
      text: '192.168.1.45 - - [01/Nov/2026:10:14:22 +0000] "GET /index.html HTTP/1.1" 200 4521 "https://portal.ntro.gov.in" "Mozilla/5.0"'
    },
    {
      label: 'Windows Event Log',
      text: 'EventID: 4625, Account Name: Administrator, Failure Reason: Unknown user name or bad password, Source Network Address: 192.168.1.88, Source Port: 54120'
    },
    {
      label: 'JSON Application',
      text: '{"timestamp":"2026-11-01T09:30:15Z","level":"ERROR","service":"auth-service","src_ip":"198.51.100.5","action":"FAILURE","username":"finance_analyst","message":"Invalid token"}'
    },
    {
      label: 'Syslog RFC 5424',
      text: '<34>1 2026-11-01T09:12:00.000Z ntro-edge-router01 kernel - - [meta sequence="1001"] Port scan detected from IP 185.220.101.9'
    },
    {
      label: 'CSV Matrix',
      text: 'timestamp,source_ip,destination_ip,protocol,action,severity\n2026-11-01T10:00:01Z,198.51.100.33,10.0.0.5,TCP,ALLOW,INFORMATIONAL'
    },
    {
      label: 'Unrecognized / Custom Format',
      text: 'RAW_DEVICE_TELEMETRY: [DEV_9918] STATUS=OK BATTERY=94% VOLTAGE=3.3V SENSOR=0x7FA'
    }
  ];

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Header */}
      <div className="pb-2 border-b border-slate-800">
        <h1 className="text-lg font-bold text-white tracking-tight">
          Automatic Log Format & Source Identification Engine
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Analyzes header signatures, field patterns, timestamps, and delimiters to identify log format and originating source type with confidence scoring.
        </p>
      </div>

      {/* Preset selector pills */}
      <div className="space-y-1.5">
        <span className="text-[11px] text-slate-400 block font-medium">Quick Test Presets:</span>
        <div className="flex flex-wrap gap-1.5">
          {samplePresets.map((p, idx) => (
            <button
              key={idx}
              onClick={() => {
                setTestInput(p.text);
                runDetection(p.text);
              }}
              className="px-2.5 py-1 text-xs bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 hover:border-slate-700 rounded transition-colors"
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {/* Main Testing Workbench Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Left: Input Textarea */}
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <Code className="w-4 h-4 text-blue-400" />
              <span>Raw Log Text to Detect</span>
            </span>
            <span className="text-[11px] text-slate-500 font-mono">
              {testInput.length} bytes
            </span>
          </div>

          <textarea
            value={testInput}
            onChange={e => setTestInput(e.target.value)}
            rows={8}
            placeholder="Paste raw log lines here..."
            className="w-full bg-[#090d18] border border-slate-800 rounded-lg p-3 font-mono text-xs text-slate-200 focus:outline-hidden focus:border-blue-500"
          />

          <button
            onClick={() => runDetection(testInput)}
            disabled={isDetecting || !testInput.trim()}
            className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-semibold flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
          >
            <Cpu className={`w-4 h-4 ${isDetecting ? 'animate-spin' : ''}`} />
            <span>{isDetecting ? 'Analyzing Signatures...' : 'Run Format Detection Engine'}</span>
          </button>
        </div>

        {/* Right: Real-time Detection Analysis */}
        <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <span>Detection Verdict & Heuristics</span>
            </span>
            {detectionResult && (
              <span className={`px-2 py-0.5 rounded font-mono text-[11px] ${
                detectionResult.detected_format === 'Unknown'
                  ? 'bg-amber-950 text-amber-400 border border-amber-800'
                  : 'bg-emerald-950 text-emerald-400 border border-emerald-800'
              }`}>
                {detectionResult.confidence}% Confidence
              </span>
            )}
          </div>

          {!detectionResult ? (
            <div className="py-12 text-center text-xs text-slate-500 space-y-2">
              <Cpu className="w-8 h-8 text-slate-600 mx-auto" />
              <p>Click "Run Format Detection Engine" or choose any preset to inspect detection signatures.</p>
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              {/* Verdict Summary */}
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 bg-slate-900/80 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block mb-1">
                    Detected Format
                  </span>
                  <span className="font-mono text-sm font-bold text-cyan-300">
                    {detectionResult.detected_format}
                  </span>
                </div>
                <div className="p-3 bg-slate-900/80 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block mb-1">
                    Originating Source
                  </span>
                  <span className="font-mono text-sm font-bold text-white capitalize">
                    {detectionResult.detected_source.replace('_', ' ')}
                  </span>
                </div>
              </div>

              {/* Confidence Meter Bar */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-slate-400 text-[11px]">
                  <span>Identification Confidence:</span>
                  <span className="font-mono font-bold text-white">{detectionResult.confidence}%</span>
                </div>
                <div className="h-2 w-full bg-slate-900 rounded-full overflow-hidden border border-slate-800">
                  <div
                    style={{ width: `${detectionResult.confidence}%` }}
                    className={`h-full rounded-full transition-all duration-300 ${
                      detectionResult.confidence >= 80
                        ? 'bg-emerald-500'
                        : detectionResult.confidence >= 50
                        ? 'bg-amber-500'
                        : 'bg-red-500'
                    }`}
                  />
                </div>
              </div>

              {/* Reason Explanation */}
              <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-800 space-y-1">
                <span className="text-slate-400 font-medium block">Detection Rationale:</span>
                <p className="text-slate-200 leading-relaxed font-sans text-xs">
                  {detectionResult.reason}
                </p>
              </div>

              {/* Matched Signatures */}
              {detectionResult.identified_patterns.length > 0 && (
                <div className="space-y-1.5">
                  <span className="text-slate-400 font-medium block text-[11px]">Matched Signatures:</span>
                  <div className="flex flex-wrap gap-1.5">
                    {detectionResult.identified_patterns.map((pat, i) => (
                      <span
                        key={i}
                        className="px-2 py-0.5 rounded bg-blue-950/60 border border-blue-800/80 text-blue-300 font-mono text-[10px]"
                      >
                        {pat}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Fallback & Custom Parser Guide */}
              {detectionResult.detected_format === 'Unknown' && (
                <div className="p-3 bg-amber-950/40 border border-amber-800/60 rounded-lg text-amber-200 space-y-2">
                  <div className="flex items-center gap-2 font-bold">
                    <AlertCircle className="w-4 h-4 text-amber-400" />
                    <span>Ambiguous or Proprietary Format</span>
                  </div>
                  <p className="text-[11px] text-amber-300/90 leading-relaxed">
                    This stream does not match standard signatures. You can create a custom regex parser rule in Parser Management to parse this format automatically without rewriting application code.
                  </p>
                  <button
                    onClick={() => onNavigate('parsers')}
                    className="px-3 py-1 bg-amber-600 hover:bg-amber-500 text-white rounded text-xs font-semibold flex items-center gap-1.5"
                  >
                    <span>Define Custom Parser in Parser Management</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Signature Reference Matrix Table */}
      <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider">
          Format Detection Signature Reference Matrix
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px]">
                <th className="pb-2 font-medium">Log Format</th>
                <th className="pb-2 font-medium">Primary Signature</th>
                <th className="pb-2 font-medium">Delimiter</th>
                <th className="pb-2 font-medium">Timestamp Standard</th>
                <th className="pb-2 font-medium">Typical Target Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
              <tr>
                <td className="py-2 text-cyan-400 font-bold">CEF</td>
                <td className="py-2 text-slate-300">CEF:Version|Vendor|Product|...</td>
                <td className="py-2 text-slate-400">Pipe (|) + key=value</td>
                <td className="py-2 text-slate-400">Epoch ms or ISO</td>
                <td className="py-2 text-slate-300">ArcSight, CheckPoint, Palo Alto</td>
              </tr>
              <tr>
                <td className="py-2 text-cyan-400 font-bold">LEEF</td>
                <td className="py-2 text-slate-300">LEEF:Version|Vendor|Product|...</td>
                <td className="py-2 text-slate-400">Pipe (|) + Tab (\t)</td>
                <td className="py-2 text-slate-400">ISO / devTime</td>
                <td className="py-2 text-slate-300">IBM QRadar, Fortinet</td>
              </tr>
              <tr>
                <td className="py-2 text-cyan-400 font-bold">Cisco ASA</td>
                <td className="py-2 text-slate-300">%ASA-Level-Code: Message</td>
                <td className="py-2 text-slate-400">Space + key/port pairs</td>
                <td className="py-2 text-slate-400">Mmm dd hh:mm:ss</td>
                <td className="py-2 text-slate-300">Cisco ASA / Firepower</td>
              </tr>
              <tr>
                <td className="py-2 text-cyan-400 font-bold">Linux Auth</td>
                <td className="py-2 text-slate-300">sshd[PID]: Failed password...</td>
                <td className="py-2 text-slate-400">Whitespace regex</td>
                <td className="py-2 text-slate-400">BSD Syslog (Mmm dd)</td>
                <td className="py-2 text-slate-300">/var/log/auth.log, secure</td>
              </tr>
              <tr>
                <td className="py-2 text-cyan-400 font-bold">Web CLF</td>
                <td className="py-2 text-slate-300">IP - - [Date] "VERB /path HTTP/1.1"</td>
                <td className="py-2 text-slate-400">Space & Quotes</td>
                <td className="py-2 text-slate-400">[DD/Mon/YYYY:HH:MM:SS TZ]</td>
                <td className="py-2 text-slate-300">Nginx, Apache, Envoy</td>
              </tr>
              <tr>
                <td className="py-2 text-cyan-400 font-bold">Windows Event</td>
                <td className="py-2 text-slate-300">EventID: 4624 / 4625 / 4672</td>
                <td className="py-2 text-slate-400">Colon / XML tags</td>
                <td className="py-2 text-slate-400">SystemTime ISO 8601</td>
                <td className="py-2 text-slate-300">Windows Active Directory</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
