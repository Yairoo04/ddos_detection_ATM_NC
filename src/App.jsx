import { useState, useEffect, useCallback } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import MainLayout from './components/layout/MainLayout';

// Legacy Views wrapped in a structure compatible with previous workflow
import DashboardView from './components/DashboardView';
import SOCMonitorView from './components/SOCMonitorView';
import LogsView from './components/LogsView';
import SettingsView from './components/SettingsView';
import PfSenseView from './components/PfSenseView';


function App() {
  const [data, setData] = useState({
    flows: [],
    ddosEvents: [],
    activeAlerts: 0,
    status: 'Normal',
    blocked_ips: [],
    timestamp: '--:--:--'
  });

  const fetchBlocked = useCallback(async () => {
    try {
      const res = await fetch('/api/blocked-ips');
      if (res.ok) {
        const body = await res.json();
        setData(prev => ({ ...prev, blocked_ips: body.ips || [] }));
      }
    } catch (e) {
      console.error('Fetch blocked failed', e);
    }
  }, []);

  const [config, setConfig] = useState({
    threshold: 0.70,
    autoBlock: false,
    whitelist: [],
    isCapturing: true,
    apiUrl: '',
    wsUrl: ''
  });

  const fetchConfig = useCallback(async () => {
    try {
      const res = await fetch('/api/config');
      if (res.ok) {
        const body = await res.json();
        setConfig(prev => ({ ...prev, ...body }));
      }
    } catch (e) {
      console.error('Fetch config failed', e);
    }
  }, []);

  useEffect(() => {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const wsUrl = `${protocol}//${host}/api/ws`;
    
    // Set default URLs if empty
    setConfig(prev => ({ 
      ...prev, 
      wsUrl: prev.wsUrl || wsUrl, 
      apiUrl: prev.apiUrl || `${window.location.protocol}//${host}` 
    }));

    const socket = new WebSocket(wsUrl);
    // ... rest of socket logic ...

    socket.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        setData(payload);
      } catch (e) {
        console.error("Data Parse Error", e);
      }
    };

    fetchBlocked();
    fetchConfig();
    return () => socket.close();
  }, [fetchBlocked, fetchConfig]);

  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<MainLayout />}>
          <Route index element={
            <DashboardView 
              flows={data.flows} 
              ddosEvents={data.ddosEvents} 
              totalFlows={data.totalFlows || 0} 
              ddosCount={data.ddosFlows || 0} 
              normalCount={data.normalFlows || 0}
              blockedIPs={data.blocked_ips}
            />
          } />
          <Route path="monitor" element={
            <SOCMonitorView 
              flows={data.flows}
              ddosEvents={data.ddosEvents}
              attackRate={data.attackRate || 0}
              totalFlows={data.flows.length}
              ddosCount={data.activeAlerts}
              blockedIPs={data.blocked_ips}
              fetchBlockedIPs={fetchBlocked}
            />
          } />
          <Route path="logs" element={
            <LogsView 
              logs={data.flows} 
              blockedIPs={data.blocked_ips} 
              fetchBlockedIPs={fetchBlocked}
            />
          } />
          <Route path="pfsense" element={<PfSenseView />} />
          <Route path="settings" element={<SettingsView config={config} setConfig={setConfig} />} />

          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
