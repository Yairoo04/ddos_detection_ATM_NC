export default function Card({ title, children, className = '', action }) {
  return (
    <div className={`bg-slate-800 rounded-xl shadow-lg border border-slate-700 overflow-hidden flex flex-col ${className}`}>
      {title && (
        <div className="px-6 py-4 border-b border-slate-700 flex justify-between items-center">
          <h3 className="font-semibold text-slate-100">{title}</h3>
          {action && <div>{action}</div>}
        </div>
      )}
      <div className="p-6 flex-1 overflow-auto">{children}</div>
    </div>
  );
}
