/**
 * @license
 * Universal Log Pre-processing Framework (ULPF)
 * Main SOC Application Container
 * Project ID: SIH26156 | NTRO | Smart India Hackathon 2026
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Navbar } from './components/Navbar';
import { Sidebar } from './components/Sidebar';
import { DashboardView } from './components/views/DashboardView';
import { UploadCenterView } from './components/views/UploadCenterView';
import { DetectionView } from './components/views/DetectionView';
import { NormalizerView } from './components/views/NormalizerView';
import { ExplorerView } from './components/views/ExplorerView';
import { AnalyticsView } from './components/views/AnalyticsView';
import { ParserManagerView } from './components/views/ParserManagerView';
import { SettingsView } from './components/views/SettingsView';
import { SecurityAnalysisView } from './components/views/SecurityAnalysisView';
import { ResultsView } from './components/views/ResultsView';
import { SampleLibraryView } from './components/views/SampleLibraryView';
import { GuidedDemoView } from './components/views/GuidedDemoView';
import { ULPF_API } from './services/api';
import { ProcessingHistoryItem, SOCStats } from './types/ulpf';

export default function App() {
  const [activeTab, setActiveTab] = useState<string>('dashboard');
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState<boolean>(false);
  const [stats, setStats] = useState<SOCStats | null>(null);
  const [history, setHistory] = useState<ProcessingHistoryItem[]>([]);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [initialLoading, setInitialLoading] = useState<boolean>(true);

  const refreshTelemetry = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [fetchedStats, fetchedHistory] = await Promise.all([
        ULPF_API.getStats(),
        ULPF_API.getHistory()
      ]);
      setStats(fetchedStats);
      setHistory(fetchedHistory);
    } catch {
      // Non-fatal fallback
    } finally {
      setIsRefreshing(false);
      setInitialLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshTelemetry();
  }, [refreshTelemetry]);

  const handleUploadSuccess = () => {
    refreshTelemetry();
  };

  const handleLoadSamples = async () => {
    setIsRefreshing(true);
    try {
      await ULPF_API.loadSamples('all');
      await refreshTelemetry();
    } finally {
      setIsRefreshing(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0a0f1d] text-slate-100 flex flex-col font-sans selection:bg-blue-600/30 selection:text-white">
      {/* Top Navbar */}
      <Navbar
        stats={stats}
        activeTab={activeTab}
        onNavigate={setActiveTab}
        onRefresh={refreshTelemetry}
        isRefreshing={isRefreshing}
      />

      {/* Main Workspace: Sidebar + Content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Collapsible Left Sidebar */}
        <Sidebar
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          isCollapsed={isSidebarCollapsed}
          onToggleCollapse={() => setIsSidebarCollapsed(!isSidebarCollapsed)}
          stats={stats}
        />

        {/* Content Viewport */}
        <main className="flex-1 overflow-y-auto p-4 lg:p-6 bg-[#0a0f1d]">
          {initialLoading ? (
            <div className="py-24 text-center space-y-3">
              <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto" />
              <p className="text-xs text-slate-400 font-mono">Initializing ULPF SOC Engine...</p>
            </div>
          ) : (
            <>
              {activeTab === 'dashboard' && (
                <DashboardView
                  stats={stats}
                  history={history}
                  onNavigate={setActiveTab}
                  onLoadSamples={handleLoadSamples}
                  isLoading={isRefreshing}
                />
              )}

              {activeTab === 'demo' && (
                <GuidedDemoView onNavigate={setActiveTab} />
              )}

              {activeTab === 'upload' && (
                <UploadCenterView
                  onSuccess={() => {
                    handleUploadSuccess();
                    setActiveTab('results');
                  }}
                  onNavigate={setActiveTab}
                />
              )}

              {activeTab === 'results' && (
                <ResultsView onNavigate={setActiveTab} />
              )}

              {activeTab === 'normalizer' && (
                <NormalizerView onNavigate={setActiveTab} />
              )}

              {activeTab === 'security' && (
                <SecurityAnalysisView onNavigate={setActiveTab} />
              )}

              {activeTab === 'explorer' && (
                <ExplorerView />
              )}

              {activeTab === 'detection' && (
                <DetectionView onNavigate={setActiveTab} />
              )}

              {activeTab === 'samples' && (
                <SampleLibraryView
                  onSuccess={handleUploadSuccess}
                  onNavigate={setActiveTab}
                />
              )}

              {activeTab === 'analytics' && (
                <AnalyticsView stats={stats} />
              )}

              {activeTab === 'parsers' && (
                <ParserManagerView />
              )}

              {activeTab === 'settings' && (
                <SettingsView onRefresh={refreshTelemetry} />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
