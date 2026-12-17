import React, { useState } from "react";
import {
  Activity,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { useStream } from "../context/StreamContext";
import { FloatingChatbot } from "../components/FloatingChatbot";
import { ToastContainer } from "../components/ToastContainer";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/incidents", label: "Incidents", icon: ShieldAlert, end: false },
  { to: "/simulator", label: "Simulator", icon: Terminal, end: false },
  { to: "/reports", label: "Reports", icon: FileText, end: false },
];

export const DashboardLayout: React.FC = () => {
  const { user, logout } = useAuth();
  const { sseConnected } = useStream();
  const navigate = useNavigate();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <div className="min-h-screen bg-burgundy p-2 sm:p-4 lg:p-5 flex flex-col">
      <ToastContainer />
      <div className="flex-1 bg-alabaster border border-charcoal flex flex-col lg:flex-row min-h-[calc(100vh-2.5rem)] overflow-hidden">
        {/* Sidebar (Burgundy Editorial Frame) */}
        <aside className="lg:w-64 bg-burgundy text-alabaster flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-charcoal shrink-0">
          <div>
            <div className="px-5 py-5 border-b border-alabaster/15 flex items-center justify-between">
              <div>
                <p className="editorial-label text-alabaster/60">Mini SOC Platform</p>
                <h1 className="font-serif text-3xl font-bold tracking-tight text-white">
                  Secura<span className="text-vermilion">AI</span>
                </h1>
              </div>
              <button
                type="button"
                className="lg:hidden text-alabaster"
                onClick={() => setMobileMenuOpen((v) => !v)}
                aria-label="Toggle navigation"
              >
                {mobileMenuOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
              </button>
            </div>

            <nav
              className={`${
                mobileMenuOpen ? "block" : "hidden"
              } lg:block px-3 py-4 space-y-1`}
            >
              {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  onClick={() => setMobileMenuOpen(false)}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3.5 py-2.5 text-xs uppercase tracking-widest font-semibold transition-colors border ${
                      isActive
                        ? "bg-vermilion text-white border-charcoal"
                        : "text-alabaster/80 border-transparent hover:border-alabaster/25 hover:text-white"
                    }`
                  }
                >
                  <Icon className="w-4 h-4" />
                  <span>{label}</span>
                </NavLink>
              ))}
            </nav>
          </div>

          <div
            className={`${
              mobileMenuOpen ? "block" : "hidden"
            } lg:block p-4 border-t border-alabaster/15 space-y-3`}
          >
            <div className="border border-alabaster/20 px-3 py-2 flex items-center justify-between">
              <span className="editorial-label text-alabaster/70 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5" />
                Live SSE
              </span>
              <span
                className={`text-[10px] font-mono uppercase px-1.5 py-0.5 ${
                  sseConnected
                    ? "bg-vermilion text-white"
                    : "bg-alabaster/10 text-alabaster/70"
                }`}
              >
                {sseConnected ? "Connected" : "Reconnecting"}
              </span>
            </div>

            <div className="flex items-center justify-between text-xs">
              <div>
                <div className="font-semibold text-white">{user?.username}</div>
                <div className="editorial-label text-alabaster/60">{user?.role}</div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 border border-alabaster/30 text-alabaster hover:bg-vermilion hover:border-charcoal text-[11px] uppercase tracking-widest transition-colors"
              >
                <LogOut className="w-3.5 h-3.5" />
                Exit
              </button>
            </div>
          </div>
        </aside>

        {/* Main Alabaster Workspace */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8 bg-alabaster">
          <Outlet />
        </main>
      </div>

      <FloatingChatbot />
    </div>
  );
};
