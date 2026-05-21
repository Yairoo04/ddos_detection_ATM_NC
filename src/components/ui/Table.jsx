export default function Table({ headers, data, renderRow }) {
  if (!data || data.length === 0) {
    return <div className="p-4 text-center text-slate-500">No data available</div>;
  }
  return (
    <div className="overflow-x-auto max-h-[400px]">
      <table className="w-full text-left border-collapse">
        <thead className="sticky top-0 bg-slate-900 border-b border-slate-700 z-10 text-slate-400 text-sm">
          <tr>
            {headers.map((h, i) => <th key={i} className="p-3 font-semibold">{h}</th>)}
          </tr>
        </thead>
        <tbody className="text-slate-300 text-sm divide-y divide-slate-800">
          {data.map((row, i) => renderRow(row, i))}
        </tbody>
      </table>
    </div>
  );
}
