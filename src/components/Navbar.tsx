/**
 * @license
 * SOC Top Navigation Bar
 * ULPF - SIH26156 NTRO
 */

import React, { useState } from 'react';
import {
  Shield,
  Activity,
  Bell,
  RefreshCw,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  Database
} from 'lucide-react';
import { SOCStats } from '../types/ulpf';

interface NavbarProps {
  stats: SOCStats | null;
  activeTab: string;
  onNavigate: (tab: string) => void;
  onRefresh: () => void;
  isRefreshing: boolean;
}

export const Navbar: React.FC<NavbarProps> = ({
  stats,
  activeTab,
  onNavigate,
  onRefresh,
  isRefreshing
}) => {
  const [showNotifications, setShowNotifications] = useState(false);

  return (
    <header className="h-14 border-b border-slate-800 bg-[#0d1424] px-4 lg:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
      {/* Brand & Breadcrumbs */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2">
          <div className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <Shield className="w-4 h-4" />
          </div>
          <div className="leading-tight">
            <span className="text-sm font-bold text-white tracking-wide">ULPF</span>
            <span className="hidden sm:inline-block text-xs text-slate-400 ml-2">
              NTRO · SIH 2026
            </span>
          </div>
        </div>

        <span className="text-slate-600 hidden sm:inline" aria-hidden="true">/</span>

        {/* Current View Indicator */}
        <div className="hidden sm:flex items-center gap-1.5 text-xs text-slate-300 capitalize">
          <span className="font-medium text-slate-200">
            {activeTab.replace('_', ' ')}
          </span>
          {stats && (
            <span className="text-slate-500 font-mono text-[11px] ml-1">
              ({stats.total_logs_processed.toLocaleString()} records)
            </span>
          )}
        </div>
      </div>

      {/* Center Engine Status & Quick Demo */}
      <div className="hidden md:flex items-center gap-3">
        <div className="flex items-center gap-3 px-3 py-1 bg-slate-900/80 rounded-md border border-slate-800 text-xs">
          <div className="flex items-center gap-1.5 text-slate-300">
            <Activity className="w-3.5 h-3.5 text-emerald-400" />
            <span className="text-slate-400">Engine:</span>
            <span className="text-emerald-400 font-medium">Universal Normalizer Active</span>
          </div>
          <span className="text-slate-700" aria-hidden="true">|</span>
          <div className="flex items-center gap-1.5 text-slate-400 font-mono text-[11px]">
            <span>Success Rate:</span>
            <span className="text-cyan-400 font-semibold">
              {stats ? `${stats.parsing_success_rate_percent}%` : '100%'}
            </span>
          </div>
        </div>

        {/* Quick Demo CTA for SIH 2026 Judges */}
        <button
          onClick={() => onNavigate('demo')}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white text-xs font-medium shadow-sm transition-all"
          title="Launch Guided Evaluation Demo for Smart India Hackathon 2026"
        >
          <span className="w-2 h-2 rounded-full bg-cyan-300 animate-ping" />
          <span>SIH 2026 Live Demo</span>
        </button>
      </div>

      {/* Right Action Controls */}
      <div className="flex items-center gap-2">
        {/* Refresh button */}
        <button
          onClick={onRefresh}
          disabled={isRefreshing}
          title="Refresh SOC Telemetry"
          className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-md transition-colors disabled:opacity-50"
          aria-label="Refresh Telemetry"
        >
          <RefreshCw className={`w-4 h-4 ${isRefreshing ? 'animate-spin text-blue-400' : ''}`} />
        </button>

        {/* Notifications */}
        <div className="relative">
          <button
            onClick={() => setShowNotifications(!showNotifications)}
            className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-md transition-colors relative"
            aria-label="SOC Notifications"
          >
            <Bell className="w-4 h-4" />
            {stats && stats.suspicious_event_count > 0 && (
              <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-amber-500" />
            )}
          </button>

          {showNotifications && (
            <div className="absolute right-0 mt-2 w-80 bg-[#131c31] border border-slate-700 rounded-lg shadow-2xl p-3 z-50">
              <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-800">
                <span className="text-xs font-semibold text-white">SOC Event Notifications</span>
                <span className="text-[10px] text-slate-400 font-mono">Real-time alerts</span>
              </div>
              <div className="space-y-2 text-xs">
                {stats && stats.suspicious_event_count > 0 ? (
                  <button
                    onClick={() => {
                      setShowNotifications(false);
                      onNavigate('security');
                    }}
                    className="w-full text-left p-2 bg-amber-950/40 hover:bg-amber-900/40 border border-amber-800/50 rounded text-amber-200 flex gap-2 transition-colors cursor-pointer"
                  >
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-semibold text-amber-300 flex items-center justify-between">
                        <span>{stats.suspicious_event_count} Security Alerts Detected</span>
                        <span className="text-[10px] underline text-cyan-400">View Rules →</span>
                      </p>
                      <p className="text-[11px] text-amber-300/80 mt-0.5">
                        Correlation flagged brute-force, web exploits, and blocked connections.
                      </p>
                    </div>
                  </button>
                ) : (
                  <div className="p-2 bg-emerald-950/30 border border-emerald-800/40 rounded text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>No unmitigated critical anomalies detected.</span>
                  </div>
                )}

                <button
                  onClick={() => {
                    setShowNotifications(false);
                    onNavigate('explorer');
                  }}
                  className="w-full text-left p-2 bg-slate-900/60 hover:bg-slate-800/60 rounded border border-slate-800 text-slate-300 flex items-center justify-between transition-colors"
                >
                  <div className="flex items-center gap-2">
                    <Database className="w-4 h-4 text-blue-400 shrink-0" />
                    <span>
                      Database repository: {stats?.total_logs_processed || 0} events
                    </span>
                  </div>
                  <span className="text-[10px] text-slate-500">Explore →</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Quick Settings Link */}
        <button
          onClick={() => onNavigate('settings')}
          className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-md transition-colors"
          aria-label="Settings"
        >
          <Sliders className="w-4 h-4" />
        </button>

        {/* Operator Profile Tag */}
        <div className="hidden lg:flex items-center gap-2 pl-2 border-l border-slate-800">
          <div className="w-7 h-7 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-xs font-semibold text-blue-400">
            NT
          </div>
          <div className="text-left leading-none">
            <span className="text-xs font-medium text-slate-200 block">SecOps Analyst</span>
            <span className="text-[10px] text-slate-500">NTRO SOC Station</span>
          </div>
        </div>
      </div>
    </header>
  );
};
