import { create } from 'zustand';

export const useStore = create((set) => ({
  // Real-time Data State
  realtimeData: {
    timestamp: '',
    traffic: 0,
    attacks: 0,
    blocked_ips: [],
    latency: 0,
    alerts: []
  },
  
  // Historical trends for charts
  trafficHistory: [],
  
  // Local cache for alerts
  allAlerts: [],

  // WebSocket Methods
  updateRealtime: (payload) => set((state) => {
    const newHistory = [...state.trafficHistory, { 
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }), 
      value: payload.traffic 
    }].slice(-20);

    return {
      realtimeData: payload,
      trafficHistory: newHistory,
      allAlerts: [...payload.alerts, ...state.allAlerts].slice(0, 100) // Deduplication ideally needed per ID
    };
  }),

  // Manual Trigger for UI Consistency
  addBlock: (ip) => set((state) => ({
    realtimeData: {
      ...state.realtimeData,
      blocked_ips: [...new Set([...state.realtimeData.blocked_ips, ip])]
    }
  })),
  
  removeBlock: (ip) => set((state) => ({
    realtimeData: {
      ...state.realtimeData,
      blocked_ips: state.realtimeData.blocked_ips.filter(i => i !== ip)
    }
  }))
}));
