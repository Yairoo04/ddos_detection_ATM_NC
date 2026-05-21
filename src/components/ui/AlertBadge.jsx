export default function AlertBadge({ severity }) {
  const colors = {
    Critical: 'bg-red-500/20 text-red-500 border-red-500/50',
    High: 'bg-orange-500/20 text-orange-500 border-orange-500/50',
    Medium: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/50',
    Low: 'bg-blue-500/20 text-blue-500 border-blue-500/50',
    Normal: 'bg-emerald-500/20 text-emerald-500 border-emerald-500/50'
  };
  const style = colors[severity] || 'bg-slate-500/20 text-slate-400 border-slate-500/50';
  return (
    <span className={`px-2.5 py-1 text-xs font-bold rounded-full border ${style}`}>
      {severity}
    </span>
  );
}
