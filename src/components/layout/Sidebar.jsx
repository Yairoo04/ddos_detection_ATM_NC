import { NavLink } from 'react-router-dom';
import { 
  ShieldAlert, 
  Activity, 
  Settings,
  List,
  Shield
} from 'lucide-react';

export default function Sidebar() {
  const links = [
    { name: 'Dashboard', path: '/', icon: Activity },
    { name: 'SOC Monitor', path: '/monitor', icon: ShieldAlert },
    { name: 'PfSense Analytics', path: '/pfsense', icon: Shield },
    { name: 'Logs', path: '/logs', icon: List },


  ];

  return (
    <div className="w-64 bg-slate-900 border-r border-slate-800 flex flex-col pt-4 pb-4 shrink-0 shadow-2xl">
      <div className="flex items-center gap-3 px-6 pb-6 border-b border-slate-800">
        <div className="w-8 h-8 rounded-lg bg-red-500/20 text-red-500 flex items-center justify-center border border-red-500/30 shadow-[0_0_15px_rgba(239,68,68,0.2)]">
          <ShieldAlert size={20} />
        </div>
        <h1 className="text-xl font-bold tracking-wider text-slate-100 uppercase">
          SOC <span className="text-red-500">Detector</span>
        </h1>
      </div>
      
      <nav className="flex-1 px-4 py-6 space-y-2 overflow-y-auto custom-scrollbar">
        {links.map((link) => (
          <NavLink
            key={link.name}
            to={link.path}
            className={({ isActive }) =>
              `flex items-center gap-3 px-4 py-3 rounded-lg transition-all duration-200 font-medium text-sm ${
                isActive 
                  ? 'bg-red-500/10 text-red-400 border border-red-500/20 shadow-[inset_0_0_10px_rgba(239,68,68,0.05)]' 
                  : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
              }`
            }
          >
            <link.icon size={18} />
            {link.name}
          </NavLink>
        ))}
      </nav>

      <div className="px-4 mt-auto border-t border-slate-800/50 pt-4">
        <NavLink 
          to="/settings"
          className={({ isActive }) =>
            `flex items-center gap-3 px-4 py-3 rounded-lg transition-all font-medium text-sm ${
              isActive ? 'bg-slate-800 text-slate-200' : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
            }`
          }
        >
          <Settings size={18} /> Settings
        </NavLink>
      </div>
    </div>
  );
}
