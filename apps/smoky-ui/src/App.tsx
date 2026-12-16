import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowUpCircle,
  FileSearch,
  FileText,
  Info,
  LayoutDashboard,
  Loader2,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import logo from "./assets/logo.png";
import { api, on } from "./api";
import { TitleBar } from "./components";
import { useI18n } from "./i18n";
import { NavCtx, type NavTarget, type Page } from "./nav";
import { useStore } from "./store";
import { About } from "./pages/About";
import { Overview } from "./pages/Overview";
import { Quarantine } from "./pages/Quarantine";
import { Reports } from "./pages/Reports";
import { Scan } from "./pages/Scan";
import { Settings } from "./pages/Settings";
import { Triage } from "./pages/Triage";

export type { Page } from "./nav";

export function App() {
  const { t, num } = useI18n();
  const { info, triage, scan, quarantineCount, openPaths, appUpdate } = useStore();
  const [target, setTarget] = useState<NavTarget>({ page: "overview" });
  const page = target.page;
  const go = useCallback((to: Page | NavTarget) => setTarget(typeof to === "string" ? { page: to } : to), []);

  // «Проверить в smoky» из проводника: при запуске и в уже открытое окно
  useEffect(() => {
    const open = (paths: string[]) => {
      if (!paths.length) return;
      go("scan");
      openPaths(paths);
    };
    api.takeStartupPaths().then(open).catch(() => {});
    const unl = on.openPaths(open);
    return () => {
      unl.then((f) => f());
    };
  }, [openPaths, go]);

  // Клик по уведомлению проверки по расписанию: открыть её отчёт
  useEffect(() => {
    const open = (id: string | null) => {
      if (id) go({ page: "reports", reportId: id });
    };
    api.takeStartupReport().then(open).catch(() => {});
    const unl = on.openReport(open);
    return () => {
      unl.then((f) => f());
    };
  }, [go]);

  // Новая страница — прокрутка наверх (или к разделу)
  useEffect(() => {
    const main = document.querySelector(".main");
    if (target.section) {
      const section = document.getElementById(target.section);
      if (section instanceof HTMLDetailsElement) section.open = true;
      section?.scrollIntoView({ block: "start" });
    } else main?.scrollTo({ top: 0 });
  }, [target]);

  const nav: { id: Page; icon: typeof Activity; busy?: boolean; badge?: number }[] = [
    { id: "overview", icon: LayoutDashboard },
    { id: "triage", icon: Activity, busy: triage.running },
    { id: "scan", icon: FileSearch, busy: scan.running },
    { id: "quarantine", icon: ShieldAlert, badge: quarantineCount },
    { id: "reports", icon: FileText },
    { id: "settings", icon: SettingsIcon },
    { id: "about", icon: Info },
  ];

  return (
    <NavCtx.Provider value={go}>
      <div className="app">
        <TitleBar />
        <div className="body">
          <nav className="sidebar" aria-label={t("nav.main")}>
            <div className="brand">
              <img src={logo} alt="" />
              <span className="name">smoky</span>
              {info && <span className="ver">v{info.version}</span>}
            </div>
            {nav.map(({ id, icon: Icon, busy, badge }) => (
              <button
                key={id}
                data-page={id}
                className={`nav ${page === id ? "active" : ""}`}
                aria-current={page === id ? "page" : undefined}
                onClick={() => go(id)}
              >
                <Icon size={17} aria-hidden />
                {t(`nav.${id}`)}
                {busy && <Loader2 size={14} className="spin badge" aria-hidden />}
                {!busy && badge ? <span className="pill tag badge">{num(badge)}</span> : null}
              </button>
            ))}
            {appUpdate?.newer && appUpdate.latest && (
              <button className="nav-update" onClick={() => go("about")}>
                <ArrowUpCircle size={14} aria-hidden />
                {t("update.available", { version: appUpdate.latest.version })}
              </button>
            )}
            {info && (
              <div className="who">
                {info.is_admin ? (
                  <>
                    <ShieldCheck size={14} style={{ color: "var(--clean)" }} aria-hidden /> {t("admin.yes")}
                  </>
                ) : (
                  <>
                    <UserRound size={14} aria-hidden /> <span>{info.user}</span>
                  </>
                )}
              </div>
            )}
          </nav>
          <main className="main">
            {page === "overview" && <Overview />}
            {page === "triage" && <Triage />}
            {page === "scan" && <Scan />}
            {page === "quarantine" && <Quarantine />}
            {page === "reports" && <Reports openId={target.reportId} />}
            {page === "settings" && <Settings />}
            {page === "about" && <About />}
          </main>
        </div>
      </div>
    </NavCtx.Provider>
  );
}
