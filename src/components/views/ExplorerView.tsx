/**
 * @license
 * Processed Log Explorer View
 * ULPF - SIH26156 NTRO
 */

import React, { useState, useEffect } from 'react';
import {
  Search,
  Filter,
  ArrowUpDown,
  Download,
  ChevronLeft,
  ChevronRight,
  Eye,
  RefreshCw,
  X,
  FileCode,
  Terminal,
  ShieldAlert
} from 'lucide-react';
import { ULPF_API } from '../../services/api';
import { FilterParams, NormalizedLogRecord } from '../../types/ulpf';
import { LogDetailsModal } from '../LogDetailsModal';

export const ExplorerView: React.FC = () => {
  const [logs, setLogs] = useState<NormalizedLogRecord[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [page, setPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(20);
  const [totalPages, setTotalPages] = useState<number>(1);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  // Filters
  const [search, setSearch] = useState<string>('');
  const [sourceType, setSourceType] = useState<string>('all');
  const [severity, setSeverity] = useState<string>('all');
  const [action, setAction] = useState<string>('all');
  const [sortBy, setSortBy] = useState<string>('timestamp');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');

  // Selected Log for Inspection Modal
  const [selectedLog, setSelectedLog] = useState<NormalizedLogRecord | null>(null);

  const fetchLogs = async () => {
    setIsLoading(true);
    try {
      const filter: FilterParams = {
        search: search.trim() || undefined,
        source_type: sourceType !== 'all' ? sourceType : undefined,
        severity: severity !== 'all' ? severity : undefined,
        action: action !== 'all' ? action : undefined,
        page,
        page_size: pageSize,
        sort_by: sortBy as any,
        sort_order: sortOrder
      };
      const res = await ULPF_API.getLogs(filter);
      setLogs(res.records);
      setTotal(res.total);
      setTotalPages(res.totalPages);
    } catch {
      // Fallback
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
  }, [page, pageSize, sourceType, severity, action, sortBy, sortOrder]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    fetchLogs();
  };

  const handleSort = (field: string) => {
    if (sortBy === field) {
      setSortOrder(sortOrder === 'asc' ? 'desc' : 'asc');
    } else {
      setSortBy(field);
      setSortOrder('desc');
    }
  };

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

  const getActionBadge = (act: string) => {
    switch (act) {
      case 'ALLOW':
      case 'SUCCESS':
        return 'text-emerald-400 bg-emerald-950/60 border-emerald-800';
      case 'DENY':
      case 'BLOCK':
      case 'DROP':
      case 'FAILURE':
        return 'text-red-400 bg-red-950/60 border-red-800';
      default:
        return 'text-slate-400 bg-slate-900 border-slate-800';
    }
  };

  const exportFiltered = (format: 'json' | 'csv') => {
    window.open(`/api/export?format=${format}`, '_blank');
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800">
        <div>
          <h1 className="text-lg font-bold text-white tracking-tight">
            Processed Log Explorer & SOC Audit Grid
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time querying, multi-field faceted filtering, and side-by-side forensic analysis across all normalized records.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => exportFiltered('csv')}
            className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-xs font-medium flex items-center gap-1.5 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </button>
          <button
            onClick={() => exportFiltered('json')}
            className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-xs font-medium flex items-center gap-1.5 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="p-3 bg-[#11192d] border border-slate-800 rounded-xl space-y-3">
        <form onSubmit={handleSearchSubmit} className="flex flex-col md:flex-row gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search by IP, username, event ID (ULPF-...), action, message, or raw log text..."
              className="w-full pl-9 pr-8 py-1.5 bg-slate-900 border border-slate-700 rounded-md text-xs text-slate-200 placeholder:text-slate-500 focus:outline-hidden focus:border-blue-500"
            />
            {search && (
              <button
                type="button"
                onClick={() => { setSearch(''); setPage(1); }}
                className="absolute right-2.5 top-2 text-slate-500 hover:text-slate-300"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
          <button
            type="submit"
            className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded-md text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors shrink-0"
          >
            <Search className="w-3.5 h-3.5" />
            <span>Search</span>
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-3 text-xs pt-1 border-t border-slate-800/80">
          <div className="flex items-center gap-1.5">
            <label htmlFor="source-type-select" className="text-slate-400 text-[11px]">Source Type:</label>
            <select
              id="source-type-select"
              aria-label="Filter by Source Type"
              value={sourceType}
              onChange={e => { setSourceType(e.target.value); setPage(1); }}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden focus:border-blue-500"
            >
              <option value="all">All Sources</option>
              <option value="firewall">Firewall</option>
              <option value="linux_auth">Linux Auth</option>
              <option value="windows_event">Windows Event</option>
              <option value="apache_access">Apache Access</option>
              <option value="nginx_access">Nginx Access</option>
              <option value="syslog">Syslog</option>
              <option value="cef">CEF</option>
              <option value="leef">LEEF</option>
              <option value="json_app">JSON Microservice</option>
              <option value="csv_firewall">CSV Network</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <label htmlFor="severity-select" className="text-slate-400 text-[11px]">Severity:</label>
            <select
              id="severity-select"
              aria-label="Filter by Severity"
              value={severity}
              onChange={e => { setSeverity(e.target.value); setPage(1); }}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden focus:border-blue-500"
            >
              <option value="all">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFORMATIONAL">Informational</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <label htmlFor="action-select" className="text-slate-400 text-[11px]">Action:</label>
            <select
              id="action-select"
              aria-label="Filter by Action"
              value={action}
              onChange={e => { setAction(e.target.value); setPage(1); }}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden focus:border-blue-500"
            >
              <option value="all">All Actions</option>
              <option value="ALLOW">ALLOW</option>
              <option value="DENY">DENY</option>
              <option value="BLOCK">BLOCK</option>
              <option value="DROP">DROP</option>
              <option value="SUCCESS">SUCCESS</option>
              <option value="FAILURE">FAILURE</option>
              <option value="ALERT">ALERT</option>
            </select>
          </div>

          <div className="ml-auto text-slate-400 text-[11px] font-mono">
            Showing {logs.length} of {total.toLocaleString()} records
          </div>
        </div>
      </div>

      {/* Main High-Density Table */}
      <div className="p-4 bg-[#11192d] border border-slate-800 rounded-xl overflow-hidden">
        {isLoading ? (
          <div className="py-12 text-center text-xs text-slate-500 space-y-2">
            <RefreshCw className="w-5 h-5 text-blue-400 animate-spin mx-auto" />
            <p>Querying normalized security repository...</p>
          </div>
        ) : logs.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-500">
            No log records matched your query or filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-mono text-[11px]">
                  <th
                    className="py-2.5 px-3 font-medium cursor-pointer hover:text-white"
                    onClick={() => handleSort('timestamp')}
                  >
                    <div className="flex items-center gap-1">
                      <span>Timestamp (UTC)</span>
                      <ArrowUpDown className="w-3 h-3" />
                    </div>
                  </th>
                  <th className="py-2.5 px-3 font-medium">Event ID</th>
                  <th className="py-2.5 px-3 font-medium">Source Type</th>
                  <th className="py-2.5 px-3 font-medium">Source IP : Port</th>
                  <th className="py-2.5 px-3 font-medium">Destination IP : Port</th>
                  <th className="py-2.5 px-3 font-medium">Event Category</th>
                  <th className="py-2.5 px-3 font-medium">Action</th>
                  <th
                    className="py-2.5 px-3 font-medium cursor-pointer hover:text-white"
                    onClick={() => handleSort('severity')}
                  >
                    <div className="flex items-center gap-1">
                      <span>Severity</span>
                      <ArrowUpDown className="w-3 h-3" />
                    </div>
                  </th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono text-xs">
                {logs.map(log => {
                  const isSuspicious = log.enrichment?.is_suspicious;
                  return (
                    <tr
                      key={log.event_id}
                      onClick={() => setSelectedLog(log)}
                      className={`hover:bg-slate-900/50 cursor-pointer transition-colors ${
                        isSuspicious ? 'bg-red-950/15' : ''
                      }`}
                    >
                      <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap text-[11px]">
                        {new Date(log.timestamp).toISOString().replace('T', ' ').substring(0, 19)}
                      </td>
                      <td className="py-2.5 px-3 text-blue-400 font-bold whitespace-nowrap">
                        {log.event_id}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 font-sans text-xs capitalize whitespace-nowrap">
                        {log.source.type.replace('_', ' ')}
                      </td>
                      <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                        {log.source.ip ? (
                          <span>
                            {log.source.ip}
                            {log.source.port ? `:${log.source.port}` : ''}
                          </span>
                        ) : (
                          <span className="text-slate-600">-</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                        {log.destination.ip ? (
                          <span>
                            {log.destination.ip}
                            {log.destination.port ? `:${log.destination.port}` : ''}
                          </span>
                        ) : (
                          <span className="text-slate-600">-</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-slate-400 text-xs font-sans capitalize">
                        {log.event.category}
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${getActionBadge(log.event.action)}`}>
                          {log.event.action}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${getSeverityBadge(log.event.severity)}`}>
                          {log.event.severity}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={`text-[10px] uppercase font-bold ${
                          log.processing_status === 'success' ? 'text-emerald-400' : 'text-red-400'
                        }`}>
                          {log.processing_status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <button
                          onClick={e => {
                            e.stopPropagation();
                            setSelectedLog(log);
                          }}
                          className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded text-xs flex items-center gap-1 ml-auto"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          <span>Inspect</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination bar */}
        <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-3 mt-2 border-t border-slate-800 text-xs text-slate-400">
          <div className="flex items-center gap-2">
            <label htmlFor="records-per-page-select" className="text-slate-500">Records per page:</label>
            <select
              id="records-per-page-select"
              aria-label="Records per page"
              value={pageSize}
              onChange={e => { setPageSize(parseInt(e.target.value, 10)); setPage(1); }}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 text-xs focus:outline-hidden"
            >
              <option value="10">10</option>
              <option value="20">20</option>
              <option value="50">50</option>
            </select>
          </div>

          <div className="flex items-center gap-2 font-mono">
            <span>
              Page {page} of {totalPages}
            </span>
            <div className="flex items-center gap-1">
              <button
                onClick={() => setPage(Math.max(1, page - 1))}
                disabled={page <= 1}
                className="p-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded disabled:opacity-40"
                aria-label="Previous page"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => setPage(Math.min(totalPages, page + 1))}
                disabled={page >= totalPages}
                className="p-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded disabled:opacity-40"
                aria-label="Next page"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Modal / Inspector */}
      {selectedLog && (
        <LogDetailsModal
          log={selectedLog}
          onClose={() => setSelectedLog(null)}
        />
      )}
    </div>
  );
};
