interface Option {
  value: string;
  label: string;
}

interface GlassDropdownProps {
  value: string;
  onChange: (value: string) => void;
  options: Option[];
  label?: string;
  className?: string;
}

export function GlassDropdown({
  value,
  onChange,
  options,
  label,
  className = "",
}: GlassDropdownProps) {
  return (
    <label className={`inline-flex flex-col gap-1 text-xs text-slate-400 ${className}`}>
      {label && <span>{label}</span>}
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="rounded-xl border border-white/15 bg-zinc-900/85 px-3 py-2 text-sm text-zinc-100 focus:border-white/35 focus:outline-none"
      >
        {options.map((o) => (
          <option key={o.value} value={o.value} className="bg-zinc-950 text-zinc-100">
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}
