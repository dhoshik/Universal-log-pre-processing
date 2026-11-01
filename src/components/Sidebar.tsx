/**
 * @license
 * Collapsible SOC Sidebar Navigation
 * ULPF - SIH26156 NTRO
 */

import React from 'react';
import {
  LayoutDashboard,
  UploadCloud,
  Cpu,
  Layers,
  Search,
  BarChart3,
  Code2,
  Settings,
  ChevronLeft,
  ChevronRight,
  ShieldCheck,
  FileCode2,
  Sparkles,
  ShieldAlert,
  FileCheck2,
  FolderOpen
} from 'lucide-react';
import { SOCStats } from '../types/ulpf';

export interface NavItem {
  id: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string | number;
  badgeColor?: string;
}

interface SidebarProps {
  activeTab: string;
  onSelectTab: (tabId: string) => void;
  isCollapsed: boolean;
  onToggleCollapse: () => void;
  stats: SOCStats | null;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelectTab,
  isCollapsed,
  onToggleCollapse,
  stats
}) => {
  const navItems: NavItem[] = [
    {
      id: 'dashboard',
      label: 'SOC Dashboard',
      icon: LayoutDashboard,
      badge: stats ? `${stats.total_logs_processed}` : undefined,
      badgeColor: 'bg-blue-950 text-blue-400 border border-blue-800'
    },
    {
      id: 'demo',
      label: 'SIH 2026 Live Demo',
      icon: Sparkles,
      badge: 'Guided',
      badgeColor: 'bg-amber-950 text-amber-300 border border-amber-800'
    },
    {
      id: 'upload',
      label: 'Multi-Format Upload',
      icon: UploadCloud
    },
    {
      id: 'results',
      label: 'Processing Results',
      icon: FileCheck2
    },
    {
      id: 'normalizer',
      label: 'Universal Normalizer',
      icon: Layers,
      badge: 'Core',
      badgeColor: 'bg-emerald-950 text-emerald-400 border border-emerald-800'
    },
    {
      id: 'security',
      label: 'Security Analysis',
      icon: ShieldAlert,
      badge: stats && stats.suspicious_event_count > 0 ? `${stats.suspicious_event_count}` : undefined,
      badgeColor: 'bg-red-950 text-red-400 border border-red-800'
    },
    {
      id: 'explorer',
      label: 'Processed Log Explorer',
      icon: Search
    },
    {
      id: 'detection',
      label: 'Format Detection',
      icon: Cpu,
      badge: '10 Formats',
      badgeColor: 'bg-cyan-950 text-cyan-400 border border-cyan-800'
    },
    {
      id: 'samples',
      label: 'Sample Log Library',
      icon: FolderOpen
    },
    {
      id: 'analytics',
      label: 'Analytics & Reports',
      icon: BarChart3
    },
    {
      id: 'parsers',
      label: 'Parser Management',
      icon: Code2
    },
    {
      id: 'settings',
      label: 'System & Schema',
      icon: Settings
    }
  ];

  return (
    <aside
      className={`bg-[#0d1424] border-r border-slate-800 flex flex-col justify-between transition-all duration-200 z-20 shrink-0 ${
        isCollapsed ? 'w-16' : 'w-64'
      }`}
    >
      {/* Top Header / Branding */}
      <div>
        <div className="h-14 border-b border-slate-800 flex items-center justify-between px-3">
          {!isCollapsed && (
            <div className="flex items-center gap-2 overflow-hidden">
              <div className="w-6 h-6 rounded bg-gradient-to-tr from-blue-600 to-cyan-500 flex items-center justify-center text-white shrink-0 shadow-sm">
                <ShieldCheck className="w-3.5 h-3.5" />
              </div>
              <div className="truncate">
                <h1 className="text-xs font-bold text-white tracking-wide truncate">
                  ULPF PLATFORM
                </h1>
                <p className="text-[10px] text-slate-400 truncate">
                  NTRO SIH26156 SOC
                </p>
              </div>
            </div>
          )}

          {isCollapsed && (
            <div className="mx-auto w-7 h-7 rounded bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
              <ShieldCheck className="w-4 h-4" />
            </div>
          )}

          <button
            onClick={onToggleCollapse}
            aria-label={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="p-1 text-slate-400 hover:text-white hover:bg-slate-800 rounded transition-colors hidden lg:block"
          >
            {isCollapsed ? (
              <ChevronRight className="w-4 h-4" />
            ) : (
              <ChevronLeft className="w-4 h-4" />
            )}
          </button>
        </div>

        {/* Navigation List */}
        <nav className="p-2 space-y-1" aria-label="Main navigation">
          {navItems.map(item => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onSelectTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2 rounded-md text-xs font-medium transition-colors text-left group ${
                  isActive
                    ? 'bg-blue-600/15 text-blue-400 border border-blue-500/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent'
                }`}
                title={isCollapsed ? item.label : undefined}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 transition-colors ${
                    isActive ? 'text-blue-400' : 'text-slate-400 group-hover:text-slate-200'
                  }`}
                />
                {!isCollapsed && (
                  <div className="flex-1 flex items-center justify-between truncate">
                    <span className="truncate">{item.label}</span>
                    {item.badge && (
                      <span
                        className={`text-[10px] px-1.5 py-0.2 rounded font-mono ${
                          item.badgeColor || 'bg-slate-800 text-slate-300'
                        }`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </div>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom Metadata & Status */}
      <div className="p-3 border-t border-slate-800 bg-[#0a0f1d]/60">
        {!isCollapsed ? (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <FileCode2 className="w-3.5 h-3.5 text-blue-400" />
                <span>Unified Schema</span>
              </span>
              <span className="font-mono text-[10px] text-emerald-400">v2.4 ULPF</span>
            </div>
            <div className="text-[10px] text-slate-500 leading-tight">
              Smart India Hackathon 2026
              <br />
              Cybersecurity & Blockchain
            </div>
          </div>
        ) : (
          <div className="flex justify-center" title="ULPF Schema v2.4">
            <FileCode2 className="w-4 h-4 text-slate-500 hover:text-slate-300" />
          </div>
        )}
      </div>
    </aside>
  );
};
