import { useState, useMemo, useCallback } from 'react';
import { Search, Download, Filter, ChevronLeft, ChevronRight, Ban, Unlock } from 'lucide-react';

// TODO: change API URL here
const API_URL = 'http://localhost:5000';

const PAGE_SIZE = 50;

const LogsView = ({ logs, blockedIPs, fetchBlockedIPs, config }) => {
  const [labelFilter, setLabelFilter] = useState('ALL');      // ALL | DDoS | Normal
  const [ipSearch, setIpSearch] = useState('');
  const [timeFrom, setTimeFrom] = useState('');
  const [timeTo, setTimeTo] = useState('');
  const [page, setPage] = useState(0);
  const apiUrl = config?.apiUrl || API_URL;

  // Filtered logs
  const filtered = useMemo(() => {
    return logs.filter((f) => {
      // Label filter
      const isAttack = f.is_attack === true || f.is_ddos === true || f.label === 'DDoS';
      if (labelFilter === 'DDoS' && !isAttack) return false;
      if (labelFilter === 'Normal' && isAttack) return false;

      // IP search
      if (ipSearch) {
        const q = ipSearch.toLowerCase();
        if (
          !(f.src_ip || '').toLowerCase().includes(q) &&
          !(f.dst_ip || '').toLowerCase().includes(q)
        )
          return false;
      }

      // Time range
      if (timeFrom) {
        try {
          const ft = new Date(timeFrom).getTime();
          const et = new Date(f.timestamp.replace(' ', 'T')).getTime();
          if (et < ft) return false;
        } catch { /* ignore */ }
      }
      if (timeTo) {
        try {
          const tt = new Date(timeTo).getTime();
          const et = new Date(f.timestamp.replace(' ', 'T')).getTime();
          if (et > tt) return false;
        } catch { /* ignore */ }
      }

      return true;
    });
  }, [logs, labelFilter, ipSearch, timeFrom, timeTo]);

  // Pagination
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const pageData = useMemo(() => {
    const start = page * PAGE_SIZE;
    return filtered.slice(start, start + PAGE_SIZE);
  }, [filtered, page]);

  // Reset page on filter change
  useMemo(() => setPage(0), [labelFilter, ipSearch, timeFrom, timeTo]);

  // Export CSV
  const handleExport = useCallback(() => {
    const headers = ['timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'label', 'probability'];
    const rows = filtered.map((f) =>
      [f.timestamp, f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.protocol, f.is_ddos ? 1 : 0, f.probability].join(',')
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ddos_logs_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }, [filtered]);

  // Block / Unblock
  const handleBlock = useCallback(async (ip) => {
    try {
      await fetch(`${apiUrl}/api/block`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip }) });
      fetchBlockedIPs?.();
    } catch (e) { console.error('Block failed', e); }
  }, [apiUrl, fetchBlockedIPs]);

  const handleUnblock = useCallback(async (ip) => {
    try {
      await fetch(`${apiUrl}/api/unblock`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip }) });
      fetchBlockedIPs?.();
    } catch (e) { console.error('Unblock failed', e); }
  }, [apiUrl, fetchBlockedIPs]);

  const isBlocked = (ip) => blockedIPs.includes(ip);

  const protocolName = (p) => {
    const num = Number(p);
    if (num === 1) return 'ICMP';
    if (num === 6) return 'TCP';
    if (num === 17) return 'UDP';
    return 'Other';
  };

  return (
    <div className="flex-1 p-6 space-y-4 overflow-y-auto">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-white">Traffic Logs</h1>
        <button
          onClick={handleExport}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-blue-600/20 text-blue-400 hover:bg-blue-600/30 cursor-pointer transition-colors"
        >
          <Download size={14} />
          Export CSV
        </button>
      </div>

      {/* === FILTERS === */}
      <div className="bg-[#1e293b] rounded-xl p-4 border border-gray-800">
        <div className="flex flex-wrap gap-3 items-end">
          <div>
            <label className="text-[10px] text-gray-500 uppercase block mb-1">Label</label>
            <select
              value={labelFilter}
              onChange={(e) => setLabelFilter(e.target.value)}
              className="bg-[#0f172a] border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-gray-300 outline-none focus:border-blue-500"
            >
              <option value="ALL">All</option>
              <option value="DDoS">DDoS</option>
              <option value="Normal">Normal</option>
            </select>
          </div>
          <div className="flex-1 min-w-[200px]">
            <label className="text-[10px] text-gray-500 uppercase block mb-1">IP Search</label>
            <div className="relative">
              <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-gray-500" />
              <input
                type="text"
                value={ipSearch}
                onChange={(e) => setIpSearch(e.target.value)}
                placeholder="Search src/dst IP..."
                className="w-full bg-[#0f172a] border border-gray-700 rounded-lg pl-8 pr-3 py-1.5 text-xs text-gray-300 outline-none focus:border-blue-500"
              />
            </div>
          </div>
          <div>
            <label className="text-[10px] text-gray-500 uppercase block mb-1">From</label>
            <input
              type="datetime-local"
              value={timeFrom}
              onChange={(e) => setTimeFrom(e.target.value)}
              className="bg-[#0f172a] border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-gray-300 outline-none focus:border-blue-500"
            />
          </div>
          <div>
            <label className="text-[10px] text-gray-500 uppercase block mb-1">To</label>
            <input
              type="datetime-local"
              value={timeTo}
              onChange={(e) => setTimeTo(e.target.value)}
              className="bg-[#0f172a] border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-gray-300 outline-none focus:border-blue-500"
            />
          </div>
          <div className="text-xs text-gray-500 flex items-center gap-1 pb-1">
            <Filter size={12} />
            {filtered.length} results
          </div>
        </div>
      </div>

      {/* === TABLE === */}
      <div className="bg-[#1e293b] rounded-xl border border-gray-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#0f172a]">
              <tr className="text-gray-500 uppercase text-[10px]">
                <th className="text-left p-3">Timestamp</th>
                <th className="text-left p-3">Src IP</th>
                <th className="text-left p-3">Dst IP</th>
                <th className="text-left p-3">Src Port</th>
                <th className="text-left p-3">Dst Port</th>
                <th className="text-left p-3">Protocol</th>
                <th className="text-left p-3">Label</th>
                <th className="text-left p-3">Probability</th>
                <th className="text-left p-3">Action</th>
              </tr>
            </thead>
            <tbody>
              {pageData.length === 0 ? (
                <tr>
                  <td colSpan="9" className="text-center text-gray-600 py-10">No logs match the filter criteria</td>
                </tr>
              ) : (
                pageData.map((f, i) => {
                  const isDDoS = f.is_ddos === true || f.label === 'DDoS' || f.label === 1;
                  const blocked = isBlocked(f.src_ip);
                  return (
                    <tr key={i} className={`border-b border-gray-800/50 transition-colors ${isDDoS ? 'hover:bg-red-500/5' : 'hover:bg-gray-800/30'}`}>
                      <td className="p-3 text-gray-400 font-mono whitespace-nowrap">{f.timestamp}</td>
                      <td className={`p-3 font-mono ${isDDoS ? 'text-red-400' : 'text-gray-300'}`}>{f.src_ip}</td>
                      <td className="p-3 text-gray-400 font-mono">{f.dst_ip}</td>
                      <td className="p-3 text-gray-500">{f.src_port}</td>
                      <td className="p-3 text-gray-500">{f.dst_port}</td>
                      <td className="p-3 text-gray-500">{protocolName(f.protocol)}</td>
                      <td className="p-3">
                        <span className={`inline-block px-2 py-0.5 rounded-full text-[10px] font-semibold ${isDDoS ? 'bg-red-500/20 text-red-400' : 'bg-green-500/20 text-green-400'
                          }`}>
                          {isDDoS ? 'DDoS' : 'Normal'}
                        </span>
                      </td>
                      <td className="p-3">
                        <div className="flex items-center gap-2">
                          <div className="w-20 bg-gray-800 rounded-full h-1.5">
                            <div
                              className={`h-1.5 rounded-full transition-all ${isDDoS ? 'bg-red-500' : 'bg-green-500'}`}
                              style={{ width: `${(f.probability || 0) * 100}%` }}
                            />
                          </div>
                          <span className="text-gray-500 w-10 text-right">{((f.probability || 0) * 100).toFixed(0)}%</span>
                        </div>
                      </td>
                      <td className="p-3">
                        {blocked ? (
                          <button
                            onClick={() => handleUnblock(f.src_ip)}
                            className="flex items-center gap-1 px-2 py-1 rounded text-[10px] font-medium bg-blue-500/20 text-blue-400 hover:bg-blue-500/30 cursor-pointer"
                          >
                            <Unlock size={10} />
                            Unblock
                          </button>
                        ) : (
                          <button
                            onClick={() => handleBlock(f.src_ip)}
                            className="flex items-center gap-1 px-2 py-1 rounded text-[10px] font-medium bg-red-500/20 text-red-400 hover:bg-red-500/30 cursor-pointer"
                          >
                            <Ban size={10} />
                            Block
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between px-4 py-3 border-t border-gray-800 bg-[#0f172a]">
          <span className="text-xs text-gray-500">
            Page {page + 1} of {totalPages} · {filtered.length} total
          </span>
          <div className="flex gap-1">
            <button
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="p-1.5 rounded hover:bg-gray-800 disabled:opacity-30 cursor-pointer disabled:cursor-not-allowed"
            >
              <ChevronLeft size={14} className="text-gray-400" />
            </button>
            <button
              disabled={page >= totalPages - 1}
              onClick={() => setPage((p) => p + 1)}
              className="p-1.5 rounded hover:bg-gray-800 disabled:opacity-30 cursor-pointer disabled:cursor-not-allowed"
            >
              <ChevronRight size={14} className="text-gray-400" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default LogsView;