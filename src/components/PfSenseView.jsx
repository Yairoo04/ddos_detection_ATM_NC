import { useState, useEffect, useMemo } from 'react';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  AreaChart, Area
} from 'recharts';
import { Cpu, HardDrive, Clock, Activity, Shield, AlertTriangle, ArrowDown, ArrowUp } from 'lucide-react';

const PfSenseView = () => {
  const [data, setData] = useState({
    system: null,
    wan: null,
    lan: null,
    recent_blocks: []
  });
  const [history, setHistory] = useState({
    wan_in: [],
    wan_out: [],
    lan_in: [],
    lan_out: []
  });
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    try {
      const res = await fetch('/api/pfsense/data');
      if (res.ok) {
        const body = await res.json();
        setData(body);
        
        // Update history for graphs
        if (body.wan && body.lan) {
          const now = new Date().toLocaleTimeString([], { hour12: false });
          setHistory(prev => ({
            wan_in: [...prev.wan_in.slice(-20), { time: now, value: body.wan.in / 1024 / 1024 }],
            wan_out: [...prev.wan_out.slice(-20), { time: now, value: body.wan.out / 1024 / 1024 }],
            lan_in: [...prev.lan_in.slice(-20), { time: now, value: body.lan.in / 1024 / 1024 }],
            lan_out: [...prev.lan_out.slice(-20), { time: now, value: body.lan.out / 1024 / 1024 }]
          }));
        }
      }
    } catch (e) {
      console.error('PfSense fetch failed', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  if (loading && !data.system) {
    return (
      <div className="flex-1 flex items-center justify-center bg-[#0f172a]">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-500"></div>
      </div>
    );
  }

  return (
    <div className="flex-1 p-6 space-y-6 overflow-y-auto bg-[#0f172a]">
      <div className="flex justify-between items-center">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <Shield className="text-blue-500" /> PfSense Firewall Analytics
        </h1>
        <div className="flex items-center gap-2 text-xs text-gray-400">
            <div className={`w-2 h-2 rounded-full ${data.system ? 'bg-green-500' : 'bg-red-500'}`} />
            {data.system ? 'Connected' : 'Disconnected'}
        </div>
      </div>

      {/* --- SYSTEM METRICS --- */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <MetricCard 
          icon={Cpu} 
          title="CPU Usage" 
          value={`${data.system?.cpu_usage || 0}%`} 
          detail={data.system?.load_avg || '0.00, 0.00, 0.00'} 
        />
        <MetricCard 
          icon={HardDrive} 
          title="Memory Usage" 
          value={`${data.system?.mem_usage || 0}%`} 
          detail="RAM Utilization" 
        />
        <MetricCard 
          icon={Clock} 
          title="Uptime" 
          value={data.system?.uptime || '0:00:00'} 
          detail="System Stability" 
        />
      </div>

      {/* --- TRAFFIC GRAPHS --- */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <GraphCard 
          title="WAN Bandwidth" 
          data={history.wan_in} 
          dataOut={history.wan_out} 
          color="#3b82f6" 
          colorOut="#f59e0b"
          icon={Globe}
        />
        <GraphCard 
          title="LAN Bandwidth" 
          data={history.lan_in} 
          dataOut={history.lan_out} 
          color="#10b981" 
          colorOut="#8b5cf6"
          icon={Activity}
        />
      </div>

      {/* --- FIREWALL LOGS --- */}
      <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800">
        <h2 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <AlertTriangle size={16} className="text-red-400" /> Top Blocked Connections
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-gray-500 border-b border-gray-800">
                <th className="text-left p-2">Source IP</th>
                <th className="text-left p-2">Destination IP</th>
                <th className="text-left p-2">Action</th>
                <th className="text-left p-2">Status</th>
              </tr>
            </thead>
            <tbody>
              {data.recent_blocks?.length === 0 ? (
                <tr><td colSpan="4" className="text-center text-gray-600 py-6">No block events found</td></tr>
              ) : (
                data.recent_blocks?.map((b, i) => (
                  <tr key={i} className="border-b border-gray-800/50 hover:bg-gray-800">
                    <td className="p-2 text-red-400">{b.src}</td>
                    <td className="p-2 text-gray-300">{b.dst}</td>
                    <td className="p-2 text-gray-400 uppercase">{b.action}</td>
                    <td className="p-2">
                        <span className="px-2 py-0.5 rounded-full bg-red-500/10 text-red-500 text-[10px]">Blocked</span>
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

const MetricCard = ({ icon: Icon, title, value, detail }) => (
  <div className="bg-[#1e293b] rounded-xl p-5 border border-gray-800 hover:border-gray-700 transition-colors">
    <div className="flex items-center justify-between mb-4">
      <div className="p-2 bg-gray-800/50 rounded-lg">
        <Icon size={20} className="text-blue-400" />
      </div>
      <span className="text-[10px] text-gray-500 uppercase tracking-wider font-semibold">{title}</span>
    </div>
    <div>
      <h3 className="text-2xl font-bold text-white mb-1">{value}</h3>
      <p className="text-xs text-gray-500">{detail}</p>
    </div>
  </div>
);

const GraphCard = ({ title, data, dataOut, color, colorOut, icon: Icon }) => (
  <div className="bg-[#1e293b] rounded-xl p-5 border border-gray-800">
    <div className="flex items-center justify-between mb-6">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-gray-800/50 rounded-lg">
          <Icon size={18} className="text-gray-400" />
        </div>
        <h3 className="text-sm font-semibold text-gray-200">{title}</h3>
      </div>
      <div className="flex gap-4">
        <div className="flex items-center gap-2">
            <div className="w-2 h-2 rounded-full" style={{ backgroundColor: color }} />
            <span className="text-[10px] text-gray-400 flex items-center gap-1"><ArrowDown size={10} /> IN</span>
        </div>
        <div className="flex items-center gap-2">
            <div className="w-2 h-2 rounded-full" style={{ backgroundColor: colorOut }} />
            <span className="text-[10px] text-gray-400 flex items-center gap-1"><ArrowUp size={10} /> OUT</span>
        </div>
      </div>
    </div>
    <div className="h-[200px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data.map((d, i) => ({ ...d, out: dataOut[i]?.value }))}>
          <defs>
            <linearGradient id={`gradIn-${title}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={color} stopOpacity={0.3}/>
              <stop offset="95%" stopColor={color} stopOpacity={0}/>
            </linearGradient>
            <linearGradient id={`gradOut-${title}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={colorOut} stopOpacity={0.3}/>
              <stop offset="95%" stopColor={colorOut} stopOpacity={0}/>
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />
          <XAxis dataKey="time" hide />
          <YAxis tick={{ fill: '#64748b', fontSize: 10 }} tickFormatter={(val) => `${val.toFixed(1)}M`} />
          <Tooltip 
            contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: 8 }}
            itemStyle={{ fontSize: '10px' }}
          />
          <Area type="monotone" dataKey="value" stroke={color} fillOpacity={1} fill={`url(#gradIn-${title})`} strokeWidth={2} />
          <Area type="monotone" dataKey="out" stroke={colorOut} fillOpacity={1} fill={`url(#gradOut-${title})`} strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  </div>
);

export default PfSenseView;
