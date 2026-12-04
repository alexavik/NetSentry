import type { ReactNode } from "react";

export interface ColumnDef<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  className?: string;
}

interface GlassTableProps<T> {
  columns: ColumnDef<T>[];
  rows: T[];
  rowKey: (row: T) => string | number;
  emptyMessage?: string;
  onRowClick?: (row: T) => void;
}

export function GlassTable<T>({
  columns,
  rows,
  rowKey,
  emptyMessage = "No records available yet.",
  onRowClick,
}: GlassTableProps<T>) {
  if (rows.length === 0) {
    return (
      <div className="rounded-xl border border-dashed border-white/15 bg-zinc-950/50 px-4 py-8 text-center text-sm text-zinc-400">
        {emptyMessage}
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-white/12 bg-zinc-950/45">
      <table className="w-full text-left text-xs sm:text-sm">
        <thead className="border-b border-white/12 bg-zinc-900/75 text-[11px] uppercase tracking-wider text-zinc-300">
          <tr>
            {columns.map((c) => (
              <th key={c.key} className={`px-3.5 py-3 font-semibold ${c.className || ""}`}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-white/5">
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
              className={`transition-colors hover:bg-white/5 ${
                onRowClick ? "cursor-pointer" : ""
              }`}
            >
              {columns.map((c) => (
                <td key={c.key} className={`px-3.5 py-3 text-slate-200 ${c.className || ""}`}>
                  {c.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
