import { NavLink } from "react-router-dom";
import { classNames } from "../../lib/utils";

interface NavItem {
  to: string;
  label: string;
  icon: string;
}

const NAV: NavItem[] = [
  { to: "/", label: "Dashboard", icon: "▣" },
  { to: "/alerts", label: "Alerts", icon: "▲" },
  { to: "/events", label: "Events", icon: "≡" },
  { to: "/packets", label: "Packet Explorer", icon: "⌗" },
  { to: "/flows", label: "Flows", icon: "⇄" },
  { to: "/hosts", label: "Hosts", icon: "◇" },
  { to: "/ingest", label: "Import", icon: "↓" },
  { to: "/rules", label: "Detection Rules", icon: "⚙" },
  { to: "/about", label: "About", icon: "ⓘ" },
];

export function Sidebar() {
  return (
    <aside className="flex h-full w-14 shrink-0 flex-col border-r border-[--color-border] bg-[--color-panel] md:w-56">
      <div className="flex items-center gap-2 px-3 py-4 md:px-4">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#22d3ee" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          <path d="m9 12 2 2 4-4" />
        </svg>
        <div className="hidden leading-tight md:block">
          <div className="text-sm font-semibold tracking-wide">SOC Monitor</div>
          <div className="text-[10px] uppercase tracking-widest text-[--color-text-dim]">Threat Console</div>
        </div>
      </div>
      <nav className="flex-1 px-2 py-2">
        <ul className="space-y-1">
          {NAV.map((item) => (
            <li key={item.to}>
              <NavLink
                to={item.to}
                end={item.to === "/"}
                title={item.label}
                className={({ isActive }) =>
                  classNames(
                    "flex items-center justify-center gap-2 rounded-md px-2 py-2 text-sm transition-colors md:justify-start md:px-3",
                    isActive
                      ? "bg-[--color-panel-2] text-[--color-accent]"
                      : "text-[--color-text-dim] hover:bg-[--color-panel-2] hover:text-[--color-text]"
                  )
                }
              >
                <span aria-hidden className="w-4 text-center text-[--color-text-dim]">{item.icon}</span>
                <span className="hidden md:inline">{item.label}</span>
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
      <div className="hidden border-t border-[--color-border] px-4 py-3 text-[10px] uppercase tracking-widest text-[--color-text-dim] md:block">
        Defensive simulation • portfolio demo
      </div>
    </aside>
  );
}
