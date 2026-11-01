/**
 * @license
 * High-Performance SOC Vector Charts
 * ULPF - SIH26156 NTRO
 */

import React from 'react';
import { SeverityLevel } from '../../types/ulpf';

export interface TimelineDataPoint {
  hour: string;
  count: number;
  failed: number;
}

export const HourlyTimelineChart: React.FC<{ data: TimelineDataPoint[] }> = ({ data }) => {
  if (!data || data.length === 0) {
    return <div className="text-xs text-slate-500 py-8 text-center">No timeline activity recorded yet.</div>;
  }

  const maxVal = Math.max(1, ...data.map(d => d.count));
  const height = 120;
  const paddingX = 25;
  const paddingY = 15;
  const width = 450;
  const graphWidth = width - paddingX * 2;
  const graphHeight = height - paddingY * 2;

  const points = data.map((d, i) => {
    const x = paddingX + (i / Math.max(1, data.length - 1)) * graphWidth;
    const y = height - paddingY - (d.count / maxVal) * graphHeight;
    return { x, y, ...d };
  });

  const pathD = points.reduce((acc, p, i) => `${acc} ${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`, '');
  const areaD = `${pathD} L ${points[points.length - 1].x} ${height - paddingY} L ${points[0].x} ${height - paddingY} Z`;

  return (
    <div className="w-full overflow-x-auto">
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-32 select-none">
        <defs>
          <linearGradient id="timelineGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.4" />
            <stop offset="100%" stopColor="#3b82f6" stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {/* Grid lines */}
        {[0, 0.5, 1].map((ratio, i) => {
          const y = height - paddingY - ratio * graphHeight;
          return (
            <line
              key={i}
              x1={paddingX}
              y1={y}
              x2={width - paddingX}
              y2={y}
              stroke="#1e293b"
              strokeDasharray="3 3"
              strokeWidth="1"
            />
          );
        })}

        {/* Gradient Area */}
        <path d={areaD} fill="url(#timelineGrad)" />

        {/* Line */}
        <path d={pathD} fill="none" stroke="#38bdf8" strokeWidth="2" strokeLinecap="round" />

        {/* Points & Labels */}
        {points.map((p, i) => (
          <g key={i}>
            <circle cx={p.x} cy={p.y} r="3" fill="#38bdf8" stroke="#0f172a" strokeWidth="1.5" />
            <text
              x={p.x}
              y={height - 2}
              textAnchor="middle"
              className="text-[9px] fill-slate-500 font-mono"
            >
              {p.hour.replace(' UTC', '')}
            </text>
            <text
              x={p.x}
              y={p.y - 6}
              textAnchor="middle"
              className="text-[10px] fill-cyan-300 font-mono font-medium"
            >
              {p.count}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
};

export const SeverityDistributionBar: React.FC<{ distribution: Record<SeverityLevel, number> }> = ({
  distribution
}) => {
  const severities: Array<{ key: SeverityLevel; label: string; color: string; border: string }> = [
    { key: 'CRITICAL', label: 'Critical', color: 'bg-red-500', border: 'border-red-600' },
    { key: 'HIGH', label: 'High', color: 'bg-orange-500', border: 'border-orange-600' },
    { key: 'MEDIUM', label: 'Medium', color: 'bg-amber-500', border: 'border-amber-600' },
    { key: 'LOW', label: 'Low', color: 'bg-blue-500', border: 'border-blue-600' },
    { key: 'INFORMATIONAL', label: 'Info', color: 'bg-slate-500', border: 'border-slate-600' }
  ];

  const total = Object.values(distribution).reduce((a, b) => a + b, 0);

  return (
    <div className="space-y-3">
      {/* Segmented bar */}
      <div className="h-2.5 w-full bg-slate-900 rounded-full overflow-hidden flex border border-slate-800">
        {total === 0 ? (
          <div className="h-full w-full bg-slate-800" />
        ) : (
          severities.map(s => {
            const count = distribution[s.key] || 0;
            if (count === 0) return null;
            const pct = (count / total) * 100;
            return (
              <div
                key={s.key}
                style={{ width: `${pct}%` }}
                className={`h-full ${s.color} transition-all duration-300`}
                title={`${s.label}: ${count} (${Math.round(pct)}%)`}
              />
            );
          })
        )}
      </div>

      {/* Legend & Counts */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
        {severities.map(s => {
          const count = distribution[s.key] || 0;
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          return (
            <div key={s.key} className="p-2 bg-slate-900/60 rounded border border-slate-800/80">
              <div className="flex items-center gap-1.5 mb-1">
                <span className={`w-2 h-2 rounded-full ${s.color}`} />
                <span className="text-[11px] text-slate-400">{s.label}</span>
              </div>
              <div className="flex items-baseline justify-between">
                <span className="text-sm font-bold text-white font-mono tabular-nums">{count}</span>
                <span className="text-[10px] text-slate-500 font-mono">{pct}%</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const SourceTypeBreakdown: React.FC<{ distribution: Record<string, number> }> = ({
  distribution
}) => {
  const entries = Object.entries(distribution).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((acc, curr) => acc + curr[1], 0);

  if (entries.length === 0) {
    return <div className="text-xs text-slate-500 py-4 text-center">No source distribution data</div>;
  }

  const formatLabels: Record<string, string> = {
    firewall: 'Firewall (Cisco/Palo)',
    linux_auth: 'Linux Auth (sshd/pam)',
    windows_event: 'Windows Security Event',
    apache_access: 'Apache Web Access',
    nginx_access: 'Nginx Access',
    syslog: 'Syslog (RFC5424/3164)',
    cef: 'ArcSight CEF',
    leef: 'IBM QRadar LEEF',
    json_app: 'JSON Microservices',
    csv_firewall: 'CSV Traffic Matrix',
    custom: 'Custom Configured'
  };

  return (
    <div className="space-y-2">
      {entries.map(([source, count]) => {
        const pct = total > 0 ? Math.round((count / total) * 100) : 0;
        return (
          <div key={source} className="text-xs">
            <div className="flex items-center justify-between mb-1">
              <span className="text-slate-300 font-medium">
                {formatLabels[source] || source.replace('_', ' ').toUpperCase()}
              </span>
              <div className="flex items-center gap-2">
                <span className="font-mono text-slate-200 tabular-nums">{count} logs</span>
                <span className="text-[10px] text-slate-500 font-mono">({pct}%)</span>
              </div>
            </div>
            <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden border border-slate-800">
              <div
                style={{ width: `${pct}%` }}
                className="h-full bg-blue-500 rounded-full transition-all duration-300"
              />
            </div>
          </div>
        );
      })}
    </div>
  );
};

export const TrafficVerdictGauge: React.FC<{ allowed: number; blocked: number; other: number }> = ({
  allowed,
  blocked,
  other
}) => {
  const total = allowed + blocked + other;
  const allowPct = total > 0 ? Math.round((allowed / total) * 100) : 0;
  const blockPct = total > 0 ? Math.round((blocked / total) * 100) : 0;

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between text-xs">
        <div className="flex items-center gap-2">
          <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" />
          <span className="text-slate-300">Allowed / Success:</span>
          <span className="font-mono font-bold text-white tabular-nums">{allowed} ({allowPct}%)</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="w-2.5 h-2.5 rounded-sm bg-red-500" />
          <span className="text-slate-300">Blocked / Denied:</span>
          <span className="font-mono font-bold text-white tabular-nums">{blocked} ({blockPct}%)</span>
        </div>
      </div>

      <div className="h-3 w-full bg-slate-900 rounded-full overflow-hidden flex border border-slate-800">
        <div style={{ width: `${allowPct}%` }} className="h-full bg-emerald-500 transition-all" />
        <div style={{ width: `${blockPct}%` }} className="h-full bg-red-500 transition-all" />
        {other > 0 && <div className="h-full bg-slate-600 flex-1" />}
      </div>
    </div>
  );
};
