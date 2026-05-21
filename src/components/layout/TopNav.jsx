import { Bell, Search, User } from 'lucide-react';
import AlertBadge from '../ui/AlertBadge';

export default function TopNav() {
  return (
    <header className="h-16 bg-slate-900 border-b border-slate-800 flex items-center justify-between px-6 shrink-0 relative z-10">
      
      {/* Left side: Global Search */}
      <div className="flex-1 max-w-xl">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" size={18} />
          <input 
            type="text" 
            placeholder="Search IPs, Flow IDs, or Alerts..." 
            className="w-full bg-slate-800 border border-slate-700 text-slate-200 text-sm rounded-lg pl-10 pr-4 py-2 focus:outline-none focus:border-red-500/50 focus:ring-1 focus:ring-red-500/50 transition-shadow"
          />
        </div>
      </div>

      {/* Right side: Status and Profile */}
      <div className="flex items-center gap-6">
        <div className="flex items-center gap-3 pr-6 border-r border-slate-800">
          <span className="text-sm text-slate-400">System Status</span>
          <div className="flex items-center gap-2 bg-emerald-500/10 border border-emerald-500/20 px-3 py-1 rounded-full">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
            <span className="text-emerald-400 text-xs font-bold tracking-wide">SECURE</span>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <button className="relative text-slate-400 hover:text-slate-200 transition-colors">
            <Bell size={20} />
            <span className="absolute -top-1 -right-1 w-2.5 h-2.5 bg-red-500 rounded-full border-2 border-slate-900"></span>
          </button>
          
          <div className="flex items-center gap-3 pl-2 cursor-pointer group">
            <div className="w-8 h-8 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center group-hover:border-slate-500 transition-colors">
              <User size={16} className="text-slate-400" />
            </div>
            <div className="hidden md:block">
              <p className="text-sm font-medium text-slate-200">Admin</p>
              <p className="text-xs text-slate-500">SOC Analyst</p>
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}
