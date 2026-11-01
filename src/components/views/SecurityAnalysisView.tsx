/**
 * @license
 * Security Analysis & Threat Correlation View
 * ULPF - SIH26156 NTRO
 */

import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Flame,
  ShieldCheck,
  Terminal,
  RefreshCw,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Download,
  CheckCircle2,
  Lock,
  Globe
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { SecurityAlert } from '../../types/ulpf';

export const SecurityAnalysisView: React.FC<{ onNavigate: (tabId: string) => void }> = ({ onNavigate }) => {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null);

  const fetchAlerts = async () => {
    setIsLoading(true);
    try {
      const data = await ULPF_API.getSecurityAlerts();
      setAlerts(data);
      if (data.length > 0 && !expandedAlertId) {
        setExpandedAlertId(data[0].id);
      }
    } catch {
      // Fallback
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, []);

  const filteredAlerts = alerts.filter(a => {
    if (selectedSeverity !== 'all' && a.severity !== selectedSeverity) return false;
    if (selectedCategory !== 'all' && a.category !== selectedCategory) return false;
    return true;
  });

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

  const getCategoryLabel = (cat: string) => {
    switch (cat) {
      case 'brute_force':
        return 'Multiple Failed Logins';
      case 'suspicious_ip':
        return 'Suspicious IP Address';
      case 'unauthorized_access':
        return 'Unauthorized Access';
      case 'firewall_blocked':
        return 'Firewall Blocked';
      case 'unusual_login':
        return 'Unusual Login Activity';
      case 'exploit_attempt':
        return 'Exploit Probe (SQLi)';
      default:
        return cat.replace('_', ' ');
    }
  };

  const counts = {
    critical: alerts.filter(a => a.severity === 'CRITICAL').length,
    high: alerts.filter(a => a.severity === 'HIGH').length,
    medium: alerts.filter(a => a.severity === 'MEDIUM').length,
    low: alerts.filter(a => a.severity === 'LOW').length,
    total: alerts.length
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold text-white tracking-tight">
              Rule-Based Security Analysis & Threat Correlation
            </h1>
            <span className="text-xs px-2 py-0.5 rounded bg-red-950 text-red-400 border border-red-800 font-mono font-semibold">
              Live Threat Engine
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time correlation across parsed records detecting brute force, suspicious scanning IPs, web exploits, firewall blocks, and unusual logins.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchAlerts}
            disabled={isLoading}
            className="p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded transition-colors"
            title="Refresh alerts"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin text-blue-400' : ''}`} />
          </button>
          <button
            onClick={() => window.open('/api/export-summary?format=markdown', '_blank')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-xs font-medium flex items-center gap-1.5 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Audit Summary (MD)</span>
          </button>
        </div>
      </div>

      {/* Security Threat Summary Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="p-3 bg-[#11192d] border border-slate-800 rounded-lg">
          <span className="text-[11px] text-slate-400 block mb-0.5">Total Correlated Alerts</span>
          <span className="text-xl font-bold text-white font-mono tabular-nums">{counts.total}</span>
          <span className="text-[10px] text-slate-500 block mt-1">Rule-based triggers</span>
        </div>
        <div className="p-3 bg-red-950/20 border border-red-900/50 rounded-lg">
          <span className="text-[11px] text-red-300 block mb-0.5">Critical Alerts</span>
          <span className="text-xl font-bold text-red-400 font-mono tabular-nums">{counts.critical}</span>
          <span className="text-[10px] text-red-400/80 block mt-1">Immediate action</span>
        </div>
        <div className="p-3 bg-orange-950/20 border border-orange-900/50 rounded-lg">
          <span className="text-[11px] text-orange-300 block mb-0.5">High Severity</span>
          <span className="text-xl font-bold text-orange-400 font-mono tabular-nums">{counts.high}</span>
          <span className="text-[10px] text-orange-400/80 block mt-1">Security attention</span>
        </div>
        <div className="p-3 bg-amber-950/20 border border-amber-900/50 rounded-lg">
          <span className="text-[11px] text-amber-300 block mb-0.5">Medium Severity</span>
          <span className="text-xl font-bold text-amber-400 font-mono tabular-nums">{counts.medium}</span>
          <span className="text-[10px] text-amber-400/80 block mt-1">Anomalous pattern</span>
        </div>
        <div className="p-3 bg-blue-950/20 border border-blue-900/50 rounded-lg">
          <span className="text-[11px] text-blue-300 block mb-0.5">Low / Informational</span>
          <span className="text-xl font-bold text-blue-400 font-mono tabular-nums">{counts.low}</span>
          <span className="text-[10px] text-blue-400/80 block mt-1">Audit telemetry</span>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="p-3 bg-[#11192d] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5">
            <label htmlFor="sec-severity-select" className="text-slate-400 text-[11px]">Filter Severity:</label>
            <select
              id="sec-severity-select"
              aria-label="Filter Severity"
              value={selectedSeverity}
              onChange={e => setSelectedSeverity(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden"
            >
              <option value="all">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <label htmlFor="sec-category-select" className="text-slate-400 text-[11px]">Threat Category:</label>
            <select
              id="sec-category-select"
              aria-label="Threat Category"
              value={selectedCategory}
              onChange={e => setSelectedCategory(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden"
            >
              <option value="all">All Categories</option>
              <option value="brute_force">Multiple Failed Logins</option>
              <option value="suspicious_ip">Suspicious IP Addresses</option>
              <option value="unauthorized_access">Unauthorized Access Attempts</option>
              <option value="firewall_blocked">Firewall Blocked Connections</option>
              <option value="unusual_login">Unusual Login Activity</option>
              <option value="exploit_attempt">Exploit Probes (SQLi)</option>
            </select>
          </div>
        </div>

        <span className="text-[11px] text-slate-400 font-mono">
          Showing {filteredAlerts.length} of {alerts.length} alerts
        </span>
      </div>

      {/* Alerts List */}
      {filteredAlerts.length === 0 ? (
        <div className="p-12 bg-[#11192d] border border-slate-800 rounded-xl text-center space-y-3">
          <ShieldCheck className="w-10 h-10 text-emerald-400 mx-auto" />
          <h3 className="text-sm font-bold text-white">No Security Alerts Matching Filters</h3>
          <p className="text-xs text-slate-400 max-w-sm mx-auto">
            All processed log entries comply with nominal operational baselines or no alerts match the active filter.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filteredAlerts.map(alert => {
            const isExpanded = expandedAlertId === alert.id;
            return (
              <div
                key={alert.id}
                className={`bg-[#11192d] border rounded-xl overflow-hidden transition-all ${
                  alert.severity === 'CRITICAL'
                    ? 'border-red-900/60 shadow-lg shadow-red-950/20'
                    : alert.severity === 'HIGH'
                    ? 'border-orange-900/50'
                    : 'border-slate-800'
                }`}
              >
                {/* Alert Accordion Header */}
                <div
                  onClick={() => setExpandedAlertId(isExpanded ? null : alert.id)}
                  className="p-4 flex items-center justify-between gap-3 cursor-pointer hover:bg-slate-900/40 transition-colors"
                >
                  <div className="flex items-center gap-3">
                    <div className={`p-2 rounded-lg border shrink-0 ${
                      alert.severity === 'CRITICAL'
                        ? 'bg-red-950 text-red-400 border-red-800'
                        : alert.severity === 'HIGH'
                        ? 'bg-orange-950 text-orange-400 border-orange-800'
                        : alert.severity === 'MEDIUM'
                        ? 'bg-amber-950 text-amber-400 border-amber-800'
                        : 'bg-blue-950 text-blue-400 border-blue-800'
                    }`}>
                      <ShieldAlert className="w-4 h-4" />
                    </div>

                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-white text-xs">{alert.rule_name}</span>
                        <span className={`text-[10px] px-2 py-0.5 rounded font-mono font-semibold border ${getSeverityBadge(alert.severity)}`}>
                          {alert.severity}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800 font-mono">
                          {alert.rule_id}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-950/60 text-blue-300 border border-blue-800/80 font-mono">
                          {getCategoryLabel(alert.category)}
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                        {alert.description}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <div className="text-right hidden sm:block">
                      <span className="text-[11px] font-mono text-slate-400 block">
                        {alert.matched_event_ids.length} event(s)
                      </span>
                      <span className="text-[10px] font-mono text-slate-500">
                        {new Date(alert.timestamp).toISOString().substring(11, 19)} UTC
                      </span>
                    </div>
                    {isExpanded ? (
                      <ChevronUp className="w-4 h-4 text-slate-400" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-slate-400" />
                    )}
                  </div>
                </div>

                {/* Expanded Details */}
                {isExpanded && (
                  <div className="p-4 pt-0 border-t border-slate-800/80 space-y-3 bg-[#0d1424]/60 text-xs">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-3">
                      <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                        <span className="text-[10px] text-slate-500 block">Source IP Address:</span>
                        <span className="font-mono text-white font-semibold">{alert.source_ip || 'Internal / Local'}</span>
                      </div>
                      <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                        <span className="text-[10px] text-slate-500 block">Target User / Entity:</span>
                        <span className="font-mono text-white font-semibold">{alert.username || 'N/A'}</span>
                      </div>
                      <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                        <span className="text-[10px] text-slate-500 block">Target Subnet / Dest:</span>
                        <span className="font-mono text-white font-semibold">{alert.destination_ip || 'Internal Host'}</span>
                      </div>
                    </div>

                    {/* Forensic Raw Log Evidence */}
                    <div className="space-y-1">
                      <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider block">
                        Raw Forensics Evidence ({alert.raw_evidence.length} samples):
                      </span>
                      <div className="p-3 bg-[#080d1a] border border-slate-800 rounded-lg space-y-1 font-mono text-[11px] text-slate-300 max-h-32 overflow-y-auto">
                        {alert.raw_evidence.map((line, idx) => (
                          <div key={idx} className="truncate select-all pb-1 border-b border-slate-900 last:border-0">
                            <span className="text-slate-500 mr-2">[{idx + 1}]</span>
                            {line}
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Actionable Mitigation Recommendation */}
                    <div className="p-3 bg-blue-950/30 border border-blue-800/40 rounded-lg flex items-start gap-2 text-slate-200">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                      <div>
                        <span className="font-semibold text-blue-300 block mb-0.5">
                          SOC Analyst Mitigation Playbook:
                        </span>
                        <p className="text-[11px] text-slate-300 leading-relaxed">
                          {alert.mitigation}
                        </p>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
