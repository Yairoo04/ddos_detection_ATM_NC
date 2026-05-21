import { useState, useCallback } from 'react';
import { Save, Plus, X, Play, Square, Wifi, Globe, Sliders } from 'lucide-react';

const SettingsView = ({ config, setConfig }) => {
  const [localConfig, setLocalConfig] = useState({ ...config });
  const [newWhitelistIP, setNewWhitelistIP] = useState('');
  const [saved, setSaved] = useState(false);
  const [loading, setLoading] = useState(false);

  // Update local state when remote config is fetched
  useState(() => {
    setLocalConfig({ ...config });
  }, [config]);

  const handleChange = (key, value) => {
    setLocalConfig((prev) => ({ ...prev, [key]: value }));
  };

  const handleSave = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(localConfig)
      });
      
      if (res.ok) {
        setConfig(localConfig);
        setSaved(true);
        setTimeout(() => setSaved(false), 2000);
      }
    } catch (e) {
      console.error('Save settings failed', e);
    } finally {
      setLoading(false);
    }
  }, [localConfig, setConfig]);

  const addWhitelist = () => {
    if (!newWhitelistIP.trim()) return;
    const trimmed = newWhitelistIP.trim();
    if (localConfig.whitelist.includes(trimmed)) return;
    handleChange('whitelist', [...localConfig.whitelist, trimmed]);
    setNewWhitelistIP('');
  };

  const removeWhitelist = (ip) => {
    handleChange('whitelist', localConfig.whitelist.filter((i) => i !== ip));
  };

  return (
    <div className="flex-1 p-6 space-y-6 overflow-y-auto max-w-3xl">
      <h1 className="text-2xl font-bold text-white">Settings</h1>

      {/* === DETECTION THRESHOLD === */}
      <div className="bg-[#1e293b] rounded-xl p-5 border border-gray-800 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-gray-300">
          <Sliders size={16} className="text-blue-400" />
          Detection Threshold
        </div>
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs text-gray-500">Probability threshold for DDoS classification</span>
            <span className="text-sm font-mono text-blue-400">{localConfig.threshold}</span>
          </div>
          <input
            type="range"
            min="0"
            max="1"
            step="0.01"
            value={localConfig.threshold}
            onChange={(e) => handleChange('threshold', parseFloat(e.target.value))}
            className="w-full h-1.5 bg-gray-700 rounded-lg appearance-none cursor-pointer accent-blue-500"
          />
          <div className="flex justify-between text-[10px] text-gray-600">
            <span>0 (Sensitive)</span>
            <span>1 (Conservative)</span>
          </div>
        </div>
      </div>

      {/* === AUTO BLOCK === */}
      <div className="bg-[#1e293b] rounded-xl p-5 border border-gray-800">
        <div className="flex items-center justify-between">
          <div>
            <div className="text-sm font-semibold text-gray-300">Auto-Block Attackers</div>
            <p className="text-xs text-gray-500 mt-1">Automatically block IPs when DDoS is detected</p>
          </div>
          <button
            onClick={() => handleChange('autoBlock', !localConfig.autoBlock)}
            className={`relative w-11 h-6 rounded-full transition-colors cursor-pointer ${
              localConfig.autoBlock ? 'bg-blue-600' : 'bg-gray-700'
            }`}
          >
            <div
              className={`absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                localConfig.autoBlock ? 'translate-x-5.5 left-0.5' : 'translate-x-0 left-0.5'
              }`}
              style={{ transform: localConfig.autoBlock ? 'translateX(20px)' : 'translateX(0)' }}
            />
          </button>
        </div>
      </div>

      {/* === CONNECTION CONFIG === */}
      <div className="bg-[#1e293b] rounded-xl p-5 border border-gray-800 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-gray-300">
          <Wifi size={16} className="text-green-400" />
          Connection
        </div>
        <div>
          <label className="text-[10px] text-gray-500 uppercase block mb-1">WebSocket URL</label>
          {/* TODO: change WebSocket URL here */}
          <input
            type="text"
            value={localConfig.wsUrl}
            onChange={(e) => handleChange('wsUrl', e.target.value)}
            className="w-full bg-[#0f172a] border border-gray-700 rounded-lg px-3 py-2 text-sm text-gray-300 font-mono outline-none focus:border-blue-500"
          />
        </div>
        <div>
          <label className="text-[10px] text-gray-500 uppercase block mb-1">API URL</label>
          {/* TODO: change API URL here */}
          <input
            type="text"
            value={localConfig.apiUrl}
            onChange={(e) => handleChange('apiUrl', e.target.value)}
            className="w-full bg-[#0f172a] border border-gray-700 rounded-lg px-3 py-2 text-sm text-gray-300 font-mono outline-none focus:border-blue-500"
          />
        </div>
      </div>

      {/* === WHITELIST === */}
      <div className="bg-[#1e293b] rounded-xl p-5 border border-gray-800 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-gray-300">
          <Globe size={16} className="text-purple-400" />
          IP Whitelist
        </div>
        <div className="flex gap-2">
          <input
            type="text"
            value={newWhitelistIP}
            onChange={(e) => setNewWhitelistIP(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && addWhitelist()}
            placeholder="Enter IP address..."
            className="flex-1 bg-[#0f172a] border border-gray-700 rounded-lg px-3 py-2 text-sm text-gray-300 font-mono outline-none focus:border-blue-500"
          />
          <button onClick={addWhitelist} className="px-3 py-2 bg-purple-600/20 text-purple-400 rounded-lg hover:bg-purple-600/30 cursor-pointer transition-colors">
            <Plus size={16} />
          </button>
        </div>
        {localConfig.whitelist.length > 0 ? (
          <div className="space-y-1">
            {localConfig.whitelist.map((ip, i) => (
              <div key={i} className="flex items-center justify-between bg-[#0f172a] rounded-lg px-3 py-2">
                <span className="text-xs text-gray-300 font-mono">{ip}</span>
                <button onClick={() => removeWhitelist(ip)} className="text-gray-500 hover:text-red-400 cursor-pointer">
                  <X size={14} />
                </button>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-gray-600">No whitelisted IPs</p>
        )}
      </div>

      {/* === CAPTURE CONTROL === */}
      <div className="bg-[#1e293b] rounded-xl p-5 border border-gray-800">
        <div className="text-sm font-semibold text-gray-300 mb-3">Capture Control</div>
        <div className="flex gap-3">
          <button
            onClick={() => handleChange('isCapturing', true)}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-medium cursor-pointer transition-colors ${
              localConfig.isCapturing
                ? 'bg-green-600/20 text-green-400 border border-green-500/30'
                : 'bg-gray-800 text-gray-500 hover:bg-gray-700'
            }`}
          >
            <Play size={14} />
            Start
          </button>
          <button
            onClick={() => handleChange('isCapturing', false)}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-medium cursor-pointer transition-colors ${
              !localConfig.isCapturing
                ? 'bg-red-600/20 text-red-400 border border-red-500/30'
                : 'bg-gray-800 text-gray-500 hover:bg-gray-700'
            }`}
          >
            <Square size={14} />
            Stop
          </button>
        </div>
      </div>

      {/* === SAVE BUTTON === */}
      <button
        onClick={handleSave}
        disabled={loading}
        className={`flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-medium bg-blue-600 text-white hover:bg-blue-500 cursor-pointer transition-colors ${loading ? 'opacity-50 cursor-not-allowed' : ''}`}
      >
        <Save size={16} />
        {loading ? 'Saving...' : (saved ? 'Saved ✓' : 'Save Settings')}
      </button>
    </div>
  );
};

export default SettingsView;