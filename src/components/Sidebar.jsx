import { useState, useEffect, useMemo } from 'react';
import {
  LayoutDashboard,
  Shield,
  FileText,
  Settings,
  Activity,
  Wifi,
  WifiOff,
} from 'lucide-react';

const menuItems = [
  { key: 'Dashboard', icon: LayoutDashboard, label: 'Dashboard' },
  { key: 'SOC Monitor', icon: Shield, label: 'SOC Monitor' },
  { key: 'Logs', icon: FileText, label: 'Logs' },
  { key: 'Settings', icon: Settings, label: 'Settings' },
];

const Sidebar = ({ currentView, setCurrentView, isConnected, ddosEvents }) => {
  const [blinkOn, setBlinkOn] = useState(false);

  // Kiểm tra có DDoS event trong 5s gần nhất
  const hasRecentDDoS = useMemo(() => {
    const now = Date.now();
    return ddosEvents.some((e) => {
      try {
        const t = new Date(e.timestamp.replace(' ', 'T')).getTime();
        return now - t <= 5000;
      } catch {
        return false;
      }
    });
  }, [ddosEvents]);

  // Blink effect mỗi 500ms
  useEffect(() => {
    if (!hasRecentDDoS) {
      setBlinkOn(false);
      return;
    }
    const inv = setInterval(() => setBlinkOn((p) => !p), 500);
    return () => clearInterval(inv);
  }, [hasRecentDDoS]);

  return (
    <div className="w-64 min-h-screen bg-[#0b1120] border-r border-gray-800 flex flex-col">
      {/* Header */}
      <div className="p-5 border-b border-gray-800">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center">
            <Shield size={22} className="text-white" />
          </div>
          <div>
            <h1 className="text-base font-bold text-white tracking-wide">DDoS SOC</h1>
            <p className="text-xs text-gray-500">CNN Detection v2</p>
          </div>
        </div>
      </div>

      {/* Connection Status */}
      <div className="px-5 py-3 border-b border-gray-800">
        <div className="flex items-center gap-2">
          {isConnected ? (
            <>
              <Wifi size={14} className="text-green-400" />
              <span className="text-xs text-green-400 font-medium">Connected</span>
            </>
          ) : (
            <>
              <WifiOff size={14} className="text-red-400" />
              <span className="text-xs text-red-400 font-medium">Disconnected</span>
            </>
          )}
          <div
            className={`w-2 h-2 rounded-full ml-auto ${
              isConnected ? 'bg-green-400 shadow-[0_0_6px_rgba(34,197,94,0.6)]' : 'bg-red-400'
            }`}
          />
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 p-3 space-y-1">
        {menuItems.map((item) => {
          const Icon = item.icon;
          const isActive = currentView === item.key;
          const showBadge = item.key === 'SOC Monitor' && hasRecentDDoS;

          return (
            <button
              key={item.key}
              onClick={() => setCurrentView(item.key)}
              className={`w-full flex items-center gap-3 px-4 py-2.5 rounded-lg text-sm font-medium transition-all duration-200 cursor-pointer ${
                isActive
                  ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30'
                  : 'text-gray-400 hover:bg-gray-800 hover:text-white'
              }`}
            >
              <Icon size={18} />
              <span>{item.label}</span>

              {/* Badge nhấp nháy khi có DDoS trong 5s gần nhất */}
              {showBadge && (
                <span
                  className={`ml-auto w-2.5 h-2.5 rounded-full transition-opacity duration-200 ${
                    blinkOn ? 'bg-red-500 opacity-100 shadow-[0_0_8px_rgba(239,68,68,0.7)]' : 'bg-red-500 opacity-30'
                  }`}
                />
              )}
            </button>
          );
        })}
      </nav>

      {/* Footer */}
      <div className="p-4 border-t border-gray-800">
        <div className="flex items-center gap-2 text-gray-500 text-xs">
          <Activity size={12} />
          <span>Real-time Monitoring</span>
        </div>
      </div>
    </div>
  );
};

export default Sidebar;