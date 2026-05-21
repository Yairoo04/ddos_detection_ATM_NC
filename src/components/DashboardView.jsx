import { useState, useEffect, useMemo, useCallback } from 'react';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell,
  BarChart, Bar,
} from 'recharts';
import { MapContainer, TileLayer, GeoJSON } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';
import { ShieldCheck, ShieldX, Globe, Ban, TrendingUp } from 'lucide-react';

// Use empty API URL for same-origin relative paths
const API_URL = '';

const COLORS_DONUT = ['#22c55e', '#ef4444'];

const DashboardView = ({ flows, ddosEvents, totalFlows, ddosCount, normalCount, blockedIPs, config }) => {
  const [countriesGeoJson, setCountriesGeoJson] = useState(null);
  const apiUrl = config?.apiUrl || API_URL;

  // Fetch GeoJSON
  useEffect(() => {
    const loadGeo = async () => {
      try {
        const res = await fetch('/dashboard/countries.geojson');
        if (res.ok) {
          const data = await res.json();
          setCountriesGeoJson(data);
        }
      } catch (e) {
        console.error('GeoJSON load failed', e);
        setCountriesGeoJson({ type: 'FeatureCollection', features: [] });
      }
    };
    loadGeo();
  }, []);

  // --- Line chart: flows over 5 minutes (300s sliding window) ---
  const lineData = useMemo(() => {
    // Current time in milliseconds
    const now = Date.now();
    const buckets = {};

    // Create 60 buckets (5s each) = 300s (5 mins)
    for (let i = 59; i >= 0; i--) {
      const bucketTimeSec = Math.floor((now - i * 5000) / 5000) * 5;
      buckets[bucketTimeSec] = { normal: 0, ddos: 0 };
    }

    // Fill buckets with flow data if available
    flows.forEach((f) => {
      try {
        const t = Math.floor(new Date(f.timestamp.replace(' ', 'T')).getTime() / 1000);
        const bucketTime = Math.floor(t / 5) * 5;
        if (buckets[bucketTime]) {
          if (f.is_ddos) buckets[bucketTime].ddos++;
          else buckets[bucketTime].normal++;
        }
      } catch { /* skip invalid timestamps */ }
    });

    return Object.entries(buckets).map(([sec, v]) => {
      const d = new Date(Number(sec) * 1000);
      return {
        time: d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }),
        normal: v.normal,
        ddos: v.ddos,
      };
    });
  }, [flows]);

  // --- Donut data ---
  const donutData = useMemo(() => [
    { name: 'Normal', value: normalCount || 0 },
    { name: 'DDoS', value: ddosCount || 0 },
  ], [normalCount, ddosCount]);

  // --- Protocol Donut data ---
  const protocolPieData = useMemo(() => {
    const counts = { TCP: 0, UDP: 0, ICMP: 0, Other: 0 };
    flows.forEach(f => {
      const proto = f.protocol_name || 'Other';
      if (counts[proto] !== undefined) counts[proto]++;
      else counts.Other++;
    });
    const colors = { TCP: '#3b82f6', UDP: '#f59e0b', ICMP: '#8b5cf6', Other: '#64748b' };
    return Object.entries(counts)
      .filter(([_, v]) => v > 0)
      .map(([name, value]) => ({ name, value, color: colors[name] }));
  }, [flows]);

  // --- Top 5 src_ip gây attack ---
  const topAttackers = useMemo(() => {
    const ipMap = {};
    ddosEvents.forEach((e) => {
      ipMap[e.src_ip] = (ipMap[e.src_ip] || 0) + 1;
    });
    return Object.entries(ipMap)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([ip, count]) => ({ ip, count }));
  }, [ddosEvents]);

  // --- Attacker IPs for geo highlight (fake mapping) ---
  const attackerIPs = useMemo(() => {
    const ips = new Set();
    ddosEvents.forEach((e) => ips.add(e.src_ip));
    return ips;
  }, [ddosEvents]);

  const geoJsonStyle = (feature) => ({
    color: '#1e293b',
    weight: 0.5,
    fillColor: '#1e293b',
    fillOpacity: 0.3,
  });

  const onEachFeature = (feature, layer) => {
    layer.bindTooltip(feature.properties?.name || '', { sticky: true });
  };

  // --- Recent alerts (10 DDoS mới nhất) ---
  const recentAlerts = useMemo(() => ddosEvents.slice(0, 10), [ddosEvents]);

  const handleBlockIP = useCallback(async (ip) => {
    try {
      await fetch(`${apiUrl}/api/block`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
    } catch (e) {
      console.error('Block failed', e);
    }
  }, [apiUrl]);

  return (
    <div className="flex-1 p-6 space-y-6 overflow-y-auto">
      <h1 className="text-2xl font-bold text-white">Dashboard</h1>

      {/* === METRIC CARDS === */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard icon={TrendingUp} iconColor="text-blue-400" title="Total Flows" value={totalFlows} />
        <MetricCard icon={ShieldX} iconColor="text-red-400" title="DDoS Detected" value={ddosCount} />
        <MetricCard icon={ShieldCheck} iconColor="text-green-400" title="Normal Traffic" value={normalCount} />
        <MetricCard icon={Ban} iconColor="text-yellow-400" title="Blocked IPs" value={blockedIPs.length} />
      </div>

      {/* === CHARTS ROW === */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
        {/* Line Chart */}
        <div className="lg:col-span-2 bg-[#1e293b] rounded-xl p-4 border border-gray-800">
          <h2 className="text-sm font-semibold text-gray-300 mb-4">Traffic Flow (5 Minutes)</h2>
          <ResponsiveContainer width="100%" height={280}>
            <LineChart data={lineData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis dataKey="time" tick={{ fill: '#64748b', fontSize: 10 }} interval="preserveStartEnd" />
              <YAxis tick={{ fill: '#64748b', fontSize: 10 }} />
              <Tooltip
                contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: 8 }}
                labelStyle={{ color: '#94a3b8' }}
              />
              <Line type="monotone" dataKey="normal" stroke="#22c55e" strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="ddos" stroke="#ef4444" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>

        {/* Donut Chart */}
        <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800 flex flex-col items-center justify-center">
          <h2 className="text-sm font-semibold text-gray-300 mb-2">Traffic Classification</h2>
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie
                data={donutData}
                cx="50%"
                cy="50%"
                innerRadius={55}
                outerRadius={80}
                paddingAngle={4}
                dataKey="value"
              >
                {donutData.map((_, i) => (
                  <Cell key={i} fill={COLORS_DONUT[i]} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: 8 }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="flex gap-4 text-xs text-gray-400 -mt-2">
            <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-green-500" /> Normal</span>
            <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-red-500" /> DDoS</span>
          </div>
        </div>

        {/* Protocol Donut Chart */}
        <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800 flex flex-col items-center justify-center">
          <h2 className="text-sm font-semibold text-gray-300 mb-2">Protocol Breakdown</h2>
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie
                data={protocolPieData}
                cx="50%"
                cy="50%"
                innerRadius={55}
                outerRadius={80}
                paddingAngle={4}
                dataKey="value"
              >
                {protocolPieData.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />
            </PieChart>
          </ResponsiveContainer>
          <div className="flex flex-wrap gap-x-3 gap-y-1 justify-center text-xs text-gray-400 -mt-2">
            {protocolPieData.map(entry => (
              <span key={entry.name} className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} /> {entry.name}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* === BAR CHART + MAP === */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Bar: Top Attackers */}
        <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800">
          <h2 className="text-sm font-semibold text-gray-300 mb-4">Top 5 Attacker IPs</h2>
          {topAttackers.length === 0 ? (
            <p className="text-xs text-gray-600 text-center py-8">No attacks detected</p>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={topAttackers} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} />
                <YAxis dataKey="ip" type="category" tick={{ fill: '#94a3b8', fontSize: 10 }} width={120} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: 8 }}
                />
                <Bar dataKey="count" fill="#ef4444" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        {/* Map (D3 → Leaflet) */}
        <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800">
          <h2 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Globe size={14} className="text-blue-400" />
            Attack Map
          </h2>
          <MapContainer
            center={[20, 0]}
            zoom={2}
            style={{ height: '250px', width: '100%', borderRadius: 8, background: '#0f172a' }}
            scrollWheelZoom={false}
          >
            <TileLayer
              url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
              attribution='&copy; OpenStreetMap'
              maxZoom={19}
            />
            {countriesGeoJson && (
              <GeoJSON data={countriesGeoJson} style={geoJsonStyle} onEachFeature={onEachFeature} />
            )}
          </MapContainer>
        </div>
      </div>

      {/* === RECENT ALERTS === */}
      <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800">
        <h2 className="text-sm font-semibold text-gray-300 mb-4">Recent Alerts (DDoS)</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-gray-500 border-b border-gray-800">
                <th className="text-left p-2">Time</th>
                <th className="text-left p-2">Src IP</th>
                <th className="text-left p-2">Dst IP</th>
                <th className="text-left p-2">Port</th>
                <th className="text-left p-2">Probability</th>
                <th className="text-left p-2">Action</th>
              </tr>
            </thead>
            <tbody>
              {recentAlerts.length === 0 ? (
                <tr><td colSpan="6" className="text-center text-gray-600 py-6">No alerts</td></tr>
              ) : (
                recentAlerts.map((a, i) => (
                  <tr key={i} className="border-b border-gray-800/50 hover:bg-red-500/5">
                    <td className="p-2 text-gray-400 font-mono">{a.timestamp}</td>
                    <td className="p-2 text-red-400">{a.src_ip}</td>
                    <td className="p-2 text-gray-400">{a.dst_ip}</td>
                    <td className="p-2 text-gray-500">{a.dst_port}</td>
                    <td className="p-2">
                      <div className="flex items-center gap-2">
                        <div className="w-16 bg-gray-800 rounded-full h-1.5">
                          <div className="bg-red-500 h-1.5 rounded-full" style={{ width: `${parseFloat(a.probability || 0) * 100}%` }} />
                        </div>
                        <span className="text-gray-500">{(parseFloat(a.probability || 0) * 100).toFixed(0)}%</span>
                      </div>
                    </td>
                    <td className="p-2">
                      <button
                        onClick={() => handleBlockIP(a.src_ip)}
                        className="px-2 py-1 rounded text-[10px] font-medium bg-red-500/20 text-red-400 hover:bg-red-500/30 cursor-pointer transition-colors"
                      >
                        Block IP
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

// --- Metric Card Component ---
const MetricCard = ({ icon: Icon, iconColor, title, value }) => (
  <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800 flex items-center gap-4">
    <div className={`w-10 h-10 rounded-lg bg-gray-800 flex items-center justify-center ${iconColor}`}>
      <Icon size={20} />
    </div>
    <div>
      <p className="text-xs text-gray-500">{title}</p>
      <p className="text-xl font-bold text-white">{value}</p>
    </div>
  </div>
);

export default DashboardView;