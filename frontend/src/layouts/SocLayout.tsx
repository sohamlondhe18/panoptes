import React, { useEffect, useState } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  Cpu,
  Database,
  FileSearch,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  MessageSquareWarning,
  Moon,
  Radar,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
} from "lucide-react";
import { panoptesApi } from "@/services/api";
import type { HealthResponse } from "@/types/panoptes";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/scanner", label: "Live Scanner", icon: ScanSearch },
  { to: "/attacks", label: "Attack Analysis", icon: ShieldAlert },
  { to: "/conversations", label: "Conversations", icon: MessageSquareWarning },
  { to: "/threats", label: "Threat Intel", icon: Radar },
  { to: "/models", label: "Models & Gateways", icon: Cpu },
  { to: "/evaluation", label: "Evaluation", icon: FlaskConical },
  { to: "/datasets", label: "Datasets", icon: Database },
  { to: "/audit-logs", label: "Audit Logs", icon: FileSearch },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function SocLayout({ children }: { children: React.ReactNode }) {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    return (localStorage.getItem("panoptes_theme") as "dark" | "light") || "dark";
  });

  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove("dark", "light");
    root.classList.add(theme);
    localStorage.setItem("panoptes_theme", theme);
  }, [theme]);

  useEffect(() => {
    let active = true;
    const loadHealth = () => {
      panoptesApi
        .health()
        .then((data) => {
          if (active) {
            setHealth(data);
            setHealthError(null);
          }
        })
        .catch((err: Error) => {
          if (active) {
            setHealthError(err.message);
          }
        });
    };
    loadHealth();
    const timer = setInterval(loadHealth, 30000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  return (
    <div className="flex min-h-screen bg-soc-bg text-soc-text">
      {/* Sidebar */}
      <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-soc-border bg-soc-sidebar">
        <div className="flex items-center gap-3 border-b border-soc-border px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 text-soc-primary border border-sky-500/30">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wider">PANOPTES</div>
            <div className="text-[11px] text-soc-muted">LLM Security Middleware</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors",
                    isActive
                      ? "bg-sky-500/15 text-soc-primary font-medium border border-sky-500/30"
                      : "text-soc-muted hover:bg-soc-card hover:text-soc-text border border-transparent"
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-soc-border p-4 text-xs">
          <div className="flex items-center justify-between text-soc-muted">
            <span className="flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-soc-primary" />
              Backend
            </span>
            {health ? (
              <span className="inline-flex items-center gap-1.5 text-soc-success font-medium">
                <span className="h-2 w-2 rounded-full bg-soc-success" />
                {health.status}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-soc-danger font-medium">
                <span className="h-2 w-2 rounded-full bg-soc-danger" />
                offline
              </span>
            )}
          </div>
          {health && (
            <div className="mt-1.5 text-[11px] text-soc-muted">
              DB: <span className="font-mono text-soc-text">{health.database_dialect}</span> · v{health.version}
            </div>
          )}
          {healthError && <div className="mt-1 text-[11px] text-soc-danger truncate">{healthError}</div>}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-14 items-center justify-between border-b border-soc-border bg-soc-sidebar/80 px-6 backdrop-blur">
          <div className="flex items-center gap-3 text-xs text-soc-muted">
            <span className="rounded border border-soc-border bg-soc-card px-2 py-0.5 font-mono text-soc-text">
              SOC Console
            </span>
            <span>Multi-Layer Prompt Injection Detection & Defence</span>
          </div>
          <button
            type="button"
            onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-soc-border bg-soc-card px-3 py-1.5 text-xs text-soc-text hover:border-soc-primary transition-colors"
            aria-label="Toggle theme"
          >
            {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            <span>{theme === "dark" ? "Light Theme" : "Dark Theme"}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              localStorage.removeItem("panoptes_token");
              localStorage.removeItem("panoptes_user");
              window.dispatchEvent(new Event("panoptes-auth-changed"));
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-soc-border bg-soc-card px-3 py-1.5 text-xs text-soc-text hover:border-soc-primary transition-colors"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
