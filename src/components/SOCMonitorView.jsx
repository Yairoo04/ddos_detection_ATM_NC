import { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { ShieldAlert, Clock, Zap, Ban, Unlock, AlertTriangle, Activity, Shield } from 'lucide-react';

// Use empty API URL for same-origin relative paths
const API_URL = '';

const SOCMonitorView = ({
  flows = [],
  ddosEvents = [],
  attackRate = 0,
  totalFlows = 0,
  ddosCount = 0,
  normalCount = 0,
  blockedIPs = [],
  fetchBlockedIPs,
  config
}) => {
  const liveFeedRef = useRef(null);
  const [currentTime, setCurrentTime] = useState(new Date());
  const apiUrl = config?.apiUrl || API_URL;

  // Safe access for empty datasets
  const safeFlows = Array.isArray(flows) ? flows : [];
  const safeEvents = Array.isArray(ddosEvents) ? ddosEvents : [];
  const safeBlocked = Array.isArray(blockedIPs) ? blockedIPs : [];

  // Clock realtime
  useEffect(() => {
    const inv = setInterval(() => setCurrentTime(new Date()), 1000);
    return () => clearInterval(inv);
  }, []);

  // Auto-scroll live feed
  useEffect(() => {
    if (liveFeedRef.current) {
      liveFeedRef.current.scrollTop = 0;
    }
  }, [safeFlows]);

  // Live feed: max 100 dòng
  const liveFeed = useMemo(() => safeFlows.slice(0, 100), [safeFlows]);

  // Attack Timeline: chỉ hiện DDoS events gần nhất (max 50)
  const attackTimeline = useMemo(() => safeEvents.slice(0, 50), [safeEvents]);

  // --- SEVERITY CALCULATION ---
  const severity = useMemo(() => {
    const now = Date.now();
    const last60 = safeFlows.filter((f) => {
      try {
        return now - new Date(f.timestamp?.replace(' ', 'T')).getTime() <= 60000;
      } catch { return false; }
    });
    const total = last60.length || 1;
    const ddosIn60 = last60.filter((f) => f.is_ddos).length;
    const rate = (ddosIn60 / total) * 100;

    if (rate >= 60) return { level: 'Critical', color: 'text-red-500', bg: 'bg-red-500/10 border-red-500/30', pct: rate };
    if (rate >= 30) return { level: 'High', color: 'text-orange-500', bg: 'bg-orange-500/10 border-orange-500/30', pct: rate };
    if (rate >= 10) return { level: 'Medium', color: 'text-yellow-500', bg: 'bg-yellow-500/10 border-yellow-500/30', pct: rate };
    return { level: 'Low', color: 'text-green-500', bg: 'bg-green-500/10 border-green-500/30', pct: rate };
  }, [safeFlows]);

  // --- PROTOCOL BREAKDOWN ---
  const protocolBreakdown = useMemo(() => {
    const total = safeFlows.length || 1;
    const counts = { TCP: 0, UDP: 0, Other: 0 };
    safeFlows.forEach((f) => {
      const p = Number(f.protocol);
      if (p === 6) counts.TCP++;
      else if (p === 17) counts.UDP++;
      else counts.Other++;
    });
    return {
      TCP: ((counts.TCP / total) * 100).toFixed(1),
      UDP: ((counts.UDP / total) * 100).toFixed(1),
      Other: ((counts.Other / total) * 100).toFixed(1),
    };
  }, [safeFlows]);

  // --- TOP 5 PORTS bị attack ---
  const topPorts = useMemo(() => {
    const portMap = {};
    safeEvents.forEach((e) => {
      const port = e.dst_port;
      if (port) portMap[port] = (portMap[port] || 0) + 1;
    });
    return Object.entries(portMap)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
  }, [safeEvents]);

  // --- DDOS today ---
  const ddosToday = useMemo(() => {
    const todayStr = new Date().toISOString().slice(0, 10);
    return safeEvents.filter((e) => {
      try {
        return e.timestamp?.startsWith(todayStr);
      } catch { return true; }
    }).length;
  }, [safeEvents]);

  // Block / Unblock handlers
  const handleBlock = useCallback(async (ip) => {
    try {
      await fetch(`${apiUrl}/api/block`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      fetchBlockedIPs?.();
    } catch (e) {
      console.error('Block failed:', e);
    }
  }, [apiUrl, fetchBlockedIPs]);

  const handleUnblock = useCallback(async (ip) => {
    try {
      await fetch(`${apiUrl}/api/unblock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      fetchBlockedIPs?.();
    } catch (e) {
      console.error('Unblock failed:', e);
    }
  }, [apiUrl, fetchBlockedIPs]);

  const formatTime = (ts) => {
    try {
      return ts?.split(' ')[1] || ts;
    } catch {
      return ts;
    }
  };

  return (
    <div className="flex-1 flex flex-col min-h-screen">
      {/* ===== HEADER BAR ===== */}
      <div className="flex items-center justify-between px-6 py-3 bg-[#0b1120] border-b border-gray-800">
        <div className="flex items-center gap-6">
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <ShieldAlert size={20} className="text-blue-400" />
            SOC Monitor
          </h1>
          <div className="flex items-center gap-4 text-sm">
            <div className="flex items-center gap-1.5 text-red-400">
              <Zap size={14} />
              <span>{attackRate.toFixed(2)} flows/sec</span>
            </div>
            <div className="h-4 w-px bg-gray-700" />
            <div className="flex items-center gap-1.5 text-orange-400">
              <AlertTriangle size={14} />
              <span>{ddosCount} DDoS today</span>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2 text-gray-400 text-sm">
          <Clock size={14} />
          <span className="font-mono">{currentTime.toLocaleTimeString()}</span>
        </div>
      </div>

      {/* ===== 3-COLUMN LAYOUT ===== */}
      <div className="flex-1 grid grid-cols-12 gap-0 overflow-hidden">
        {/* ===== LEFT: Attack Timeline ===== */}
        <div className="col-span-3 border-r border-gray-800 flex flex-col bg-[#0f172a]">
          <div className="px-4 py-3 border-b border-gray-800">
            <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
              <Activity size={14} className="text-red-400" />
              Attack Timeline
            </h2>
          </div>
          <div className="flex-1 overflow-y-auto px-3 py-2 space-y-1 custom-scrollbar">
            {safeEvents.map((event, idx) => (
              <div key={idx} className="flex gap-4 group">
                <div className="flex flex-col items-center">
                  <div className="w-2.5 h-2.5 rounded-full bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.5)]" />
                  <div className="w-px flex-1 bg-gray-800 my-1" />
                </div>
                <div className="pb-6">
                  <p className="text-xs font-mono text-gray-500">{event?.time || event?.timestamp || 'Unknown Time'}</p>
                  <h4 className="text-sm font-semibold text-red-400 mt-0.5">DDoS Detection</h4>
                  <p className="text-xs text-gray-400 mt-1 leading-relaxed">
                    Source: <span className="text-gray-300">{event?.src_ip || event?.source_ip || 'Unknown'}</span> →
                    Destination: <span className="text-gray-300">{event?.dst_ip || event?.destination_ip || 'Internal'}</span>
                  </p>
                  <div className="flex gap-2 mt-2">
                    <span className="px-2 py-0.5 bg-red-500/10 text-red-500 text-[10px] rounded border border-red-500/20">
                      Confidence: {((event?.probability ?? 1.0) * 100).toFixed(0)}%
                    </span>
                    <span className="px-2 py-0.5 bg-gray-800 text-gray-400 text-[10px] rounded border border-gray-700">
                      {event?.action || 'Flagged'}
                    </span>
                  </div>
                </div>
              </div>
            ))}
            {safeEvents.length === 0 && (
              <div className="flex flex-col items-center justify-center py-12 text-gray-600">
                <Shield size={32} className="opacity-20 mb-3" />
                <p className="text-xs">No attacks detected</p>
              </div>
            )}
          </div>
        </div>

        {/* ===== CENTER: Live Feed ===== */}
        <div className="col-span-5 flex flex-col bg-[#0f172a]">
          <div className="px-4 py-3 border-b border-gray-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-gray-300">Live Feed</h2>
            <span className="text-[10px] text-gray-600">{liveFeed.length} flows</span>
          </div>
          <div ref={liveFeedRef} className="flex-1 overflow-y-auto font-mono text-xs custom-scrollbar">
            {liveFeed.length === 0 ? (
              <p className="text-gray-600 text-center mt-8">Waiting for traffic data...</p>
            ) : (
              <table className="w-full">
                <thead className="sticky top-0 bg-[#0f172a] z-10">
                  <tr className="text-gray-500 text-[10px] uppercase border-b border-gray-800">
                    <th className="text-left px-3 py-2">Time</th>
                    <th className="text-left px-2 py-2">Source</th>
                    <th className="text-left px-2 py-2">Dest</th>
                    <th className="text-left px-2 py-2">Port</th>
                    <th className="text-left px-2 py-2">Label</th>
                    <th className="text-right px-3 py-2">Prob</th>
                  </tr>
                </thead>
                <tbody>
                  {liveFeed.map((f, i) => {
                    const isDDoS = f.is_ddos || f.label === 1;
                    return (
                      <tr
                        key={i}
                        className={`border-b border-gray-800/50 transition-colors ${
                          isDDoS
                            ? 'bg-red-500/5 hover:bg-red-500/10'
                            : 'hover:bg-gray-800/50'
                        }`}
                      >
                        <td className="px-3 py-1.5 text-gray-500">{formatTime(f.timestamp)}</td>
                        <td className={`px-2 py-1.5 ${isDDoS ? 'text-red-400' : 'text-gray-400'}`}>
                          {f.src_ip}
                        </td>
                        <td className="px-2 py-1.5 text-gray-400">{f.dst_ip}</td>
                        <td className="px-2 py-1.5 text-gray-500">{f.dst_port}</td>
                        <td className="px-2 py-1.5">
                          <span
                            className={`inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                              isDDoS
                                ? 'bg-red-500/20 text-red-400'
                                : 'bg-green-500/20 text-green-400'
                            }`}
                          >
                            {isDDoS ? 'DDoS' : 'Normal'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-right text-gray-500">
                          {(f.probability * 100).toFixed(0)}%
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* ===== RIGHT: Threat Intel Panel ===== */}
        <div className="col-span-4 border-l border-gray-800 flex flex-col bg-[#0f172a] overflow-y-auto custom-scrollbar">
          <div className="px-4 py-3 border-b border-gray-800">
            <h2 className="text-sm font-semibold text-gray-300">Threat Intelligence</h2>
          </div>

          <div className="p-4 space-y-4">
            {/* Severity */}
            <div className={`rounded-lg border p-3 ${severity.bg}`}>
              <div className="text-xs text-gray-500 mb-1">Severity Level</div>
              <div className={`text-2xl font-bold ${severity.color}`}>{severity.level}</div>
              <div className="text-2xl font-bold font-mono">{(attackRate ?? 0).toFixed(2)} <span className="text-sm font-normal text-gray-400">flows/sec</span></div>
          <p className="text-xs text-blue-400 mt-1">{(ddosCount ?? 0)} DDoS today</p>
              <div className="w-full bg-gray-800 rounded-full h-1.5 mt-2">
                <div
                  className={`h-1.5 rounded-full transition-all duration-500 ${
                    severity.level === 'Critical' ? 'bg-red-500' :
                    severity.level === 'High' ? 'bg-orange-500' :
                    severity.level === 'Medium' ? 'bg-yellow-500' : 'bg-green-500'
                  }`}
                  style={{ width: `${Math.min(severity.pct, 100)}%` }}
                />
              </div>
            </div>

            {/* Protocol Breakdown */}
            <div className="rounded-lg border border-gray-800 bg-[#1e293b] p-3">
              <div className="text-xs text-gray-500 mb-3">Protocol Breakdown</div>
              <div className="space-y-2">
                {[
                  { name: 'TCP', pct: protocolBreakdown.TCP, color: 'bg-blue-500' },
                  { name: 'UDP', pct: protocolBreakdown.UDP, color: 'bg-purple-500' },
                  { name: 'Other', pct: protocolBreakdown.Other, color: 'bg-gray-500' },
                ].map((p) => (
                  <div key={p.name}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-gray-400">{p.name}</span>
                      <span className="text-gray-500">{p.pct}%</span>
                    </div>
                    <div className="w-full bg-gray-800 rounded-full h-1.5">
                      <div className={`${p.color} h-1.5 rounded-full transition-all duration-300`}
                        style={{ width: `${p.pct}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Top Ports */}
            <div className="rounded-lg border border-gray-800 bg-[#1e293b] p-3">
              <div className="text-xs text-gray-500 mb-3">Top Attack Ports</div>
              {topPorts.length === 0 ? (
                <p className="text-xs text-gray-600">No attacks yet</p>
              ) : (
                <div className="space-y-1.5">
                  {topPorts.map(([port, count], i) => (
                    <div key={port} className="flex items-center gap-2">
                      <span className="text-[10px] text-gray-600 w-4">{i + 1}.</span>
                      <span className="text-xs font-mono text-orange-400">:{port}</span>
                      <div className="flex-1 bg-gray-800 rounded-full h-1">
                        <div
                          className="bg-orange-500 h-1 rounded-full"
                          style={{ width: `${(count / (topPorts[0]?.[1] || 1)) * 100}%` }}
                        />
                      </div>
                      <span className="text-[10px] text-gray-500">{count}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Blocked IPs */}
            <div className="rounded-lg border border-gray-800 bg-[#1e293b] p-3">
              <div className="flex items-center justify-between mb-3">
                <div className="text-xs text-gray-500 flex items-center gap-1.5">
                  <Ban size={12} />
                  Blocked IPs
                </div>
                <span className="text-[10px] text-gray-600">{safeBlocked.length}</span>
              </div>
              {safeBlocked.length === 0 ? (
                <p className="text-xs text-gray-600 italic">No blocked IPs</p>
              ) : (
                <div className="space-y-1.5 max-h-40 overflow-y-auto custom-scrollbar">
                  {safeBlocked.map((ip, i) => (
                    <div key={i} className="flex items-center justify-between group/ip">
                      <span className="text-xs text-gray-300 font-mono">{ip}</span>
                      <button
                        onClick={() => handleUnblock(ip)}
                        className="text-[10px] text-blue-400 hover:text-blue-300 flex items-center gap-1 cursor-pointer opacity-0 group-hover/ip:opacity-100 transition-opacity"
                      >
                        <Unlock size={10} />
                        Unblock
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default SOCMonitorView;
