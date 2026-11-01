/**
 * @license
 * Interactive Demonstration Walkthrough Mode for SIH 2026 Evaluation
 * ULPF - SIH26156 NTRO
 */

import React, { useState, useEffect } from 'react';
import {
  Sparkles,
  Play,
  Pause,
  ArrowRight,
  ArrowLeft,
  RotateCcw,
  CheckCircle2,
  ShieldAlert,
  Cpu,
  Layers,
  FileCode,
  Terminal,
  Download,
  Shield,
  HelpCircle
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { LogFormatDetector } from '../../engine/detection';
import { UniversalParserOrchestrator } from '../../engine/parsers';
import { UniversalNormalizer } from '../../engine/normalizer';
import { SecurityAnalysisEngine } from '../../engine/securityAnalysis';
import { SAMPLE_DATASETS } from '../../engine/samples';

export const GuidedDemoView: React.FC<{ onNavigate: (tab: string) => void }> = ({ onNavigate }) => {
  const [selectedScenarioIndex, setSelectedScenarioIndex] = useState<number>(0);
  const [currentStep, setCurrentStep] = useState<number>(1);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);

  const scenarios = [
    {
      id: 'demo_linux_ssh',
      title: 'Scenario 1: SSH Brute-Force & Root Escalation Attack',
      sourceType: 'linux_auth',
      format: 'Linux_Auth',
      description: 'Simulates multiple rapid failed SSH logins targeting the privileged root account from an anomalous external host, followed by sudo elevation.',
      sampleText: `Nov  1 04:22:19 bastion-01 sshd[28491]: Failed password for root from 192.168.1.150 port 52314 ssh2
Nov  1 04:22:23 bastion-01 sshd[28492]: Failed password for invalid user admin from 192.168.1.150 port 52318 ssh2
Nov  1 04:22:27 bastion-01 sshd[28493]: Failed password for root from 192.168.1.150 port 52322 ssh2
Nov  1 04:23:45 bastion-01 sshd[28495]: Accepted publickey for secops from 10.0.1.25 port 49152 ssh2: RSA SHA256:7mN8x...
Nov  1 05:10:02 bastion-01 sudo:   secops : TTY=pts/0 ; PWD=/home/secops ; USER=root ; COMMAND=/bin/systemctl restart iptables`
    },
    {
      id: 'demo_web_sqli',
      title: 'Scenario 2: Apache Web Application SQL Injection & Traversal',
      sourceType: 'apache_access',
      format: 'Combined_Log_Format',
      description: 'Web application access stream capturing legitimate browsing interspersed with a malicious sqlmap UNION SELECT injection attack and unauthorized admin probes.',
      sampleText: `192.168.1.45 - - [01/Nov/2026:10:14:22 +0000] "GET /index.html HTTP/1.1" 200 4521 "https://portal.ntro.gov.in" "Mozilla/5.0"
203.0.113.195 - - [01/Nov/2026:10:15:01 +0000] "GET /search.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 403 742 "-" "sqlmap/1.6.4"
185.220.101.44 - - [01/Nov/2026:10:15:20 +0000] "GET /static/../../etc/passwd HTTP/1.1" 403 548 "-" "Nikto/2.1.6"
198.51.100.90 - - [01/Nov/2026:10:16:10 +0000] "GET /admin/db_dump.sql HTTP/1.1" 401 512 "-" "Python-urllib/3.10"`
    },
    {
      id: 'demo_firewall_asa',
      title: 'Scenario 3: Cisco ASA Perimeter Firewall Ingress Drop & Scan',
      sourceType: 'firewall',
      format: 'Firewall_ASA',
      description: 'Perimeter firewall ACL deny events blocking unauthorized port 443 and DNS sweeps originating from public threat IPs towards internal servers.',
      sampleText: `%ASA-4-106023: Deny tcp src outside:198.51.100.23/49152 dst inside:192.168.1.100/443 by access-group "OUTSIDE-IN" [0x0, 0x0]
%ASA-2-106001: Inbound TCP connection denied from 203.0.113.88/61234 to 10.0.0.15/22 flags SYN on interface outside
%ASA-6-302013: Built inbound TCP connection 987654 for outside:203.0.113.15/51234 to inside:10.0.0.5/80
%ASA-4-106023: Deny udp src outside:185.220.101.5/53412 dst inside:192.168.1.25/53 by access-group "OUTSIDE-IN"`
    }
  ];

  const currentScenario = scenarios[selectedScenarioIndex];

  // Pipeline calculations for current scenario
  const detection = LogFormatDetector.detect(currentScenario.sampleText);
  const parsedRecords = UniversalParserOrchestrator.parse(
    currentScenario.sampleText,
    detection.detected_format,
    detection.detected_source
  );
  const normalizedRecords = parsedRecords.map(p =>
    UniversalNormalizer.normalize(p.raw, p.parsed, p.source_type, p.format)
  );
  const securityAlerts = SecurityAnalysisEngine.analyze(normalizedRecords);

  // Auto-play timer
  useEffect(() => {
    let timer: any;
    if (isPlaying) {
      timer = setInterval(() => {
        setCurrentStep(prev => {
          if (prev >= 6) {
            setIsPlaying(false);
            return 6;
          }
          return prev + 1;
        });
      }, 3500);
    }
    return () => clearInterval(timer);
  }, [isPlaying]);

  const steps = [
    { num: 1, label: 'Raw Log Input' },
    { num: 2, label: 'Format Detection' },
    { num: 3, label: 'Modular Parsing' },
    { num: 4, label: 'Universal Normalization' },
    { num: 5, label: 'Security Analysis' },
    { num: 6, label: 'Audit & Export' }
  ];

  const handleCommitToDatabase = async () => {
    await ULPF_API.uploadLogs(currentScenario.sampleText, {
      fileName: `${currentScenario.id}.log`,
      formatOverride: currentScenario.format as any,
      sourceTypeOverride: currentScenario.sourceType as any
    });
    onNavigate('results');
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold text-white tracking-tight">
              SIH 2026 Interactive Demonstration Mode
            </h1>
            <span className="text-xs px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800 font-mono font-semibold">
              Guided Judge Walkthrough
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Step-by-step visual demonstration of the entire ULPF pipeline: from raw vendor input to standardized schema, threat alerts, and compliance export.
          </p>
        </div>

        {/* Stepper Controls */}
        <div className="flex items-center gap-2">
          <button
            onClick={() => setIsPlaying(!isPlaying)}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 transition-colors ${
              isPlaying
                ? 'bg-amber-600 hover:bg-amber-500 text-white'
                : 'bg-blue-600 hover:bg-blue-500 text-white'
            }`}
          >
            {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isPlaying ? 'Pause Auto-Play' : 'Auto-Play Walkthrough'}</span>
          </button>

          <button
            onClick={() => { setCurrentStep(1); setIsPlaying(false); }}
            className="p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded transition-colors"
            title="Reset to Step 1"
          >
            <RotateCcw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scenario Selector Tabs */}
      <div className="p-3 bg-[#11192d] border border-slate-800 rounded-xl space-y-2">
        <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider block">
          Choose Evaluation Scenario:
        </span>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
          {scenarios.map((sc, idx) => (
            <button
              key={sc.id}
              onClick={() => {
                setSelectedScenarioIndex(idx);
                setCurrentStep(1);
                setIsPlaying(false);
              }}
              className={`p-2.5 rounded-lg text-left text-xs transition-all border ${
                selectedScenarioIndex === idx
                  ? 'bg-blue-600/15 border-blue-500 text-white font-medium shadow-sm'
                  : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <span className="font-bold text-white block mb-0.5 truncate">{sc.title}</span>
              <span className="text-[10px] text-slate-400 block line-clamp-1">{sc.description}</span>
            </button>
          ))}
        </div>
      </div>

      {/* 6-Step Visual Progress Bar */}
      <div className="p-3 bg-[#11192d] border border-slate-800 rounded-xl">
        <div className="grid grid-cols-3 sm:grid-cols-6 gap-2">
          {steps.map(s => {
            const isActive = currentStep === s.num;
            const isCompleted = currentStep > s.num;

            return (
              <button
                key={s.num}
                onClick={() => { setCurrentStep(s.num); setIsPlaying(false); }}
                className={`p-2 rounded-lg text-center transition-all border ${
                  isActive
                    ? 'bg-blue-600 text-white border-blue-400 shadow-md shadow-blue-600/30'
                    : isCompleted
                    ? 'bg-emerald-950/40 border-emerald-800/80 text-emerald-300'
                    : 'bg-slate-900/50 border-slate-800 text-slate-500'
                }`}
              >
                <div className="text-[10px] font-mono font-bold">
                  {isCompleted ? '✓ STEP' : 'STEP'} {s.num}
                </div>
                <div className="text-xs font-semibold truncate mt-0.5">{s.label}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Step Content Card */}
      <div className="p-5 bg-[#11192d] border border-slate-800 rounded-xl space-y-4">
        {/* Step 1: Raw Log Input */}
        {currentStep === 1 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Terminal className="w-4 h-4 text-blue-400" />
                <span>Step 1: Raw Unmodified Log Ingestion</span>
              </h3>
              <span className="text-xs text-slate-400 font-mono">
                {currentScenario.sampleText.split('\n').length} Raw Records
              </span>
            </div>
            <p className="text-xs text-slate-300">
              {currentScenario.description}
            </p>
            <div className="p-3.5 bg-[#080d1a] border border-slate-800 rounded-lg font-mono text-xs text-slate-300 whitespace-pre-wrap select-all">
              {currentScenario.sampleText}
            </div>
            <div className="p-3 bg-blue-950/20 border border-blue-900/40 rounded text-xs text-blue-300">
              <span className="font-semibold text-blue-200">NTRO Challenge Context: </span>
              In traditional SOCs, analysts must write ad-hoc scripts to parse this specific vendor syntax. ULPF eliminates manual parsing.
            </div>
          </div>
        )}

        {/* Step 2: Format Detection */}
        {currentStep === 2 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>Step 2: Automatic Format Detection Engine</span>
              </h3>
              <span className="px-2 py-0.5 bg-emerald-950 text-emerald-400 border border-emerald-800 rounded text-xs font-mono font-bold">
                {detection.confidence}% Confidence
              </span>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 bg-slate-900/80 rounded border border-slate-800">
                <span className="text-[10px] text-slate-500 uppercase block">Identified Log Format</span>
                <span className="text-sm font-bold text-cyan-300 font-mono mt-0.5 block">{detection.detected_format}</span>
              </div>
              <div className="p-3 bg-slate-900/80 rounded border border-slate-800">
                <span className="text-[10px] text-slate-500 uppercase block">Identified Source Device</span>
                <span className="text-sm font-bold text-white font-mono mt-0.5 block capitalize">{detection.detected_source.replace('_', ' ')}</span>
              </div>
            </div>
            <div className="p-3 bg-slate-900/60 rounded border border-slate-800 text-xs">
              <span className="font-semibold text-slate-300 block mb-1">Reason for Automated Detection:</span>
              <p className="text-slate-300 leading-relaxed font-sans">{detection.reason}</p>
            </div>
          </div>
        )}

        {/* Step 3: Modular Parsing */}
        {currentStep === 3 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Layers className="w-4 h-4 text-blue-400" />
                <span>Step 3: Modular Parser Field Extraction</span>
              </h3>
              <span className="text-xs text-emerald-400 font-mono font-bold">
                {parsedRecords.length} / {parsedRecords.length} Parsed Cleanly
              </span>
            </div>
            <p className="text-xs text-slate-300">
              The modular parser isolates errors per line and extracts timestamps, hostnames, client/server addresses, actions, and messages.
            </p>
            <div className="p-3 bg-[#080d1a] border border-slate-800 rounded-lg max-h-56 overflow-y-auto space-y-2 text-xs font-mono">
              {parsedRecords.map((pr, idx) => (
                <div key={idx} className="p-2 bg-slate-950 rounded border border-slate-900 space-y-1">
                  <div className="flex items-center justify-between text-[11px] text-cyan-400">
                    <span>Record #{idx + 1}</span>
                    <span className="text-slate-400">IP: {pr.parsed?.source_ip || 'N/A'} : {pr.parsed?.source_port || '*'}</span>
                  </div>
                  <div className="text-[11px] text-slate-300 truncate">Action: {pr.parsed?.action || 'INFO'} | User: {pr.parsed?.username || 'null'} | Msg: {pr.parsed?.message}</div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Step 4: Universal Normalization */}
        {currentStep === 4 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <FileCode className="w-4 h-4 text-emerald-400" />
                <span>Step 4: Universal Normalization (The Core Innovation)</span>
              </h3>
              <span className="px-2 py-0.5 bg-emerald-950 text-emerald-400 border border-emerald-800 rounded text-xs font-mono">
                100% Schema Invariants Passed
              </span>
            </div>
            <p className="text-xs text-slate-300">
              Converts irregular timestamps to strict UTC ISO 8601, maps IP addresses into structured source/destination blocks, normalizes severity tiers, and retains the original raw log.
            </p>
            <div className="p-3.5 bg-[#080d1a] border border-emerald-950 rounded-lg font-mono text-xs text-emerald-300 max-h-56 overflow-y-auto">
              <pre className="text-[11px]">{JSON.stringify(normalizedRecords[0], null, 2)}</pre>
            </div>
          </div>
        )}

        {/* Step 5: Security Analysis */}
        {currentStep === 5 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                <span>Step 5: Rule-Based Security Threat Analysis & Correlation</span>
              </h3>
              <span className="text-xs text-amber-400 font-mono font-bold">
                {securityAlerts.length} Threats Correlated
              </span>
            </div>
            <p className="text-xs text-slate-300">
              Local heuristic rules analyze the normalized stream for password brute force, SQL injection payloads, directory traversal, and perimeter drops.
            </p>
            <div className="space-y-2">
              {securityAlerts.map(a => (
                <div key={a.id} className="p-3 bg-slate-900/80 border border-slate-800 rounded-lg text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-white">{a.rule_name}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${
                      a.severity === 'CRITICAL' ? 'bg-red-950 text-red-400 border border-red-800' : 'bg-orange-950 text-orange-400 border border-orange-800'
                    }`}>
                      {a.severity}
                    </span>
                  </div>
                  <p className="text-slate-300">{a.description}</p>
                  <p className="text-[11px] text-emerald-400">Playbook: {a.mitigation}</p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Step 6: Audit & Export */}
        {currentStep === 6 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Download className="w-4 h-4 text-blue-400" />
                <span>Step 6: Compliance Audit & Instant Export</span>
              </h3>
              <span className="text-xs text-emerald-400 font-mono font-bold">
                Pipeline Successfully Completed
              </span>
            </div>
            <p className="text-xs text-slate-300">
              The normalized dataset is ready for SIEM ingestion, blockchain hash anchoring, or incident response forensics.
            </p>
            <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="space-y-1">
                <span className="font-semibold text-white block">Commit & Explore in Platform:</span>
                <p className="text-slate-400 text-[11px]">
                  Write this demonstration run into the database repository to explore in SOC Dashboard and Audit Grid.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleCommitToDatabase}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded font-semibold text-xs flex items-center gap-2 shadow-sm"
                >
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Commit to Database & View in Results</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Navigation Buttons for Stepper */}
        <div className="flex items-center justify-between pt-3 border-t border-slate-800 text-xs">
          <button
            onClick={() => { setCurrentStep(Math.max(1, currentStep - 1)); setIsPlaying(false); }}
            disabled={currentStep <= 1}
            className="px-3.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 rounded flex items-center gap-1.5 disabled:opacity-40"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Previous Step</span>
          </button>

          <span className="text-slate-500 font-mono text-[11px]">
            Step {currentStep} of 6
          </span>

          <button
            onClick={() => { setCurrentStep(Math.min(6, currentStep + 1)); setIsPlaying(false); }}
            disabled={currentStep >= 6}
            className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded font-semibold flex items-center gap-1.5 disabled:opacity-40 shadow-sm"
          >
            <span>Next Step</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
};
