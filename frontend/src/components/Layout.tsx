import { NavLink, Outlet } from "react-router";
import { useAuth } from "../auth/AuthContext";
import { useLive } from "../auth/LiveEvents";
import { Badge } from "./ui";

const PAGES: [string, string][] = [
  ["/", "Dashboard"], ["/monitoring", "Network Monitoring"], ["/detection", "Threat Detection"],
  ["/intel", "Threat Intelligence"], ["/trust", "Trust Evaluation"], ["/incidents", "Incident Management"],
  ["/response", "Response Center"], ["/graph", "Knowledge Graph"], ["/reports", "Reports"],
  ["/agents", "Agent Monitoring"], ["/settings", "Settings"],
];

export default function Layout() {
  const { user, logout } = useAuth();
  const { mode } = useLive();
  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <nav className="w-60 shrink-0 border-r border-slate-800 bg-slate-900/40 p-4">
        <div className="mb-6">
          <div className="text-sm font-semibold text-sky-300">Trust-Aware</div>
          <div className="text-xs text-slate-400">Multi-Agent Cyber Defense</div>
        </div>
        <ul className="space-y-1">
          {PAGES.map(([to, label]) => (
            <li key={to}>
              <NavLink to={to} end={to === "/"} className={({ isActive }) =>
                `block rounded-md px-3 py-2 text-sm ${isActive ? "bg-sky-600/20 text-sky-200" : "text-slate-300 hover:bg-slate-800"}`}>
                {label}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
      <div className="flex-1">
        <header className="flex items-center justify-end gap-3 border-b border-slate-800 px-6 py-3 text-sm">
          <span title={mode === "live" ? "Receiving live workflow events" : "WebSocket unavailable: refreshing every 10 s"}>
            <Badge tone={mode === "live" ? "green" : "amber"}>{mode}</Badge>
          </span>
          <span className="text-slate-300">{user?.username}</span>
          <Badge tone="violet">{user?.role}</Badge>
          <button onClick={() => void logout()} className="rounded-md px-2 py-1 text-slate-300 hover:bg-slate-800">Log out</button>
        </header>
        <main className="mx-auto max-w-7xl p-6"><Outlet /></main>
      </div>
    </div>
  );
}
