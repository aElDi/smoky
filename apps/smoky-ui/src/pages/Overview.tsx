import { useEffect, useState } from "react";
import { Activity, ArrowRight, ChevronDown, ChevronRight, Database, FileSearch, Loader2, RefreshCw, ScrollText, ShieldAlert } from "lucide-react";
import { api, errorText, on, type ReportEntry, type SigmaStatus } from "../api";
import { Counts, ErrorLine } from "../components";
import { filesWord, formatDate, formatDay, plural, useI18n } from "../i18n";
import { useNav } from "../nav";
import { StatusArt } from "../StatusArt";
import { useStore } from "../store";

/** База сигнатур: размер, дата загрузки, обновление. */
export function DbCard() {
  const { t, lang, num } = useI18n();
  const { db, dbError, updating, updateLog, updateDb } = useStore();
  const [pkg, setPkg] = useState("core");
  const days =
    db?.age_days == null
      ? ""
      : db.age_days === 0
        ? t("db.today")
        : t("db.daysAgo", { n: db.age_days, days: plural(db.age_days, "day", lang) });
  return (
    <details className="rule-row">
      <summary>
        <Database size={17} aria-hidden />
        <span>{t("overview.db")}</span>
        <span className="rule-meta">
          {dbError ? <span className="error-text">{t("overview.failed")}</span> :
            updating ? t("db.updating") : !db ? t("db.loading") :
            db.builtin_only ? <span className="needs-update">{t("db.builtin")}</span> :
            db.stale ? <span className="needs-update">{t("overview.stale")}</span> :
            <>{num(db.rule_count)} {t("db.rules")} · {formatDay(db.downloaded, lang)}</>}
        </span>
        <ChevronDown size={16} aria-hidden />
      </summary>
      <div className="rule-body stack">
        {db && !db.builtin_only && <span className="pill tag">{db.package} · {db.version}</span>}
        {!db && !dbError && (
          <div className="muted row">
            <Loader2 size={14} className="spin" /> {t("db.loading")}
          </div>
        )}
        {db && (
          <div>
            {db.builtin_only ? (
              <span style={{ color: "var(--warn)" }}>{t("db.builtin")}</span>
            ) : (
              <>
                <div className="big-num">
                  {num(db.rule_count)} <span className="muted small">{t("db.rules")}</span>
                </div>
                <div className="small" style={{ color: db.stale ? "var(--warn)" : "var(--muted)" }}>
                  {t("db.downloaded", { date: formatDay(db.downloaded, lang), days })}
                </div>
              </>
            )}
          </div>
        )}
        <ErrorLine text={dbError} />
        <div className="row">
          <label className="sr-only" htmlFor="db-pkg">
            {t("db.package")}
          </label>
          <select id="db-pkg" value={pkg} onChange={(e) => setPkg(e.target.value)} disabled={updating}>
            <option value="core">{t("db.core")}</option>
            <option value="extended">{t("db.extended")}</option>
            <option value="full">{t("db.full")}</option>
          </select>
          <button className={`btn ${db?.stale ? "primary" : ""}`} onClick={() => updateDb(pkg)} disabled={updating}>
            <RefreshCw size={14} className={updating ? "spin" : ""} />
            {updating ? t("db.updating") : t("db.update")}
          </button>
        </div>
        {updating && updateLog.length > 0 && (
          <div className="log" aria-live="polite">
            {updateLog[updateLog.length - 1]}
          </div>
        )}
      </div>
    </details>
  );
}

/** Правила Sigma (SigmaHQ Core) для проверки журналов событий. */
export function SigmaCard() {
  const { t, lang, num } = useI18n();
  const [st, setSt] = useState<SigmaStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [line, setLine] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.sigmaStatus().then(setSt).catch((e) => setErr(errorText(e)));
  }, []);
  const update = async () => {
    setBusy(true);
    setErr(null);
    setNote("");
    setLine("");
    const un = await on.sigmaLog(setLine);
    try {
      const s = await api.sigmaUpdate();
      setSt(s);
      setNote(s.up_to_date ? t("db.sigmaFresh") : t("db.sigmaUpdated"));
    } catch (e) {
      setErr(errorText(e));
    } finally {
      un();
      setBusy(false);
    }
  };
  return (
    <details className="rule-row">
      <summary>
        <ScrollText size={17} aria-hidden />
        <span>{t("db.sigma")}</span>
        <span className="rule-meta">
          {err ? <span className="error-text">{t("overview.failed")}</span> :
            busy ? t("db.updating") : !st ? t("db.loading") :
            st.tag ? <>{num(st.files)} {t("db.rules")} · {formatDay(st.downloaded, lang)}</> :
            <span className="needs-update">{t("db.sigmaNone")}</span>}
        </span>
        <ChevronDown size={16} aria-hidden />
      </summary>
      <div className="rule-body stack">
        {st?.tag && <span className="pill tag">{st.package} · {st.tag}</span>}
        <div className="muted small">{t("db.sigmaHint")}</div>
        {st && (
          <div className="small" style={{ color: st.tag ? "var(--muted)" : "var(--warn)" }}>
            {st.tag ? t("db.sigmaFiles", { n: num(st.files), date: formatDay(st.downloaded, lang) }) : t("db.sigmaNone")}
          </div>
        )}
        <ErrorLine text={err} />
        <div className="row">
          <button className={`btn ${st && !st.tag ? "primary" : ""}`} onClick={update} disabled={busy}>
            <RefreshCw size={14} className={busy ? "spin" : ""} />
            {busy ? t("db.updating") : t("db.sigmaUpdate")}
          </button>
          {!busy && note && <span className="muted small">{note}</span>}
        </div>
        {busy && line && (
          <div className="log" aria-live="polite">
            {line}
          </div>
        )}
      </div>
    </details>
  );
}


function RecentCheck({ title, Icon, report }: { title: string; Icon: typeof Activity; report?: ReportEntry }) {
  const { t, lang } = useI18n();
  const nav = useNav();
  return (
    <button
      className="recent-check"
      disabled={!report}
      onClick={() => report && nav({ page: "reports", reportId: report.id })}
      title={report && t("overview.openReport")}
    >
      <Icon size={18} aria-hidden />
      <span className="check-label">
        {title}
        <span className="muted small">{report ? formatDate(report.started, lang) : t("overview.never")}</span>
      </span>
      {report && (
        <>
          <Counts c={{ ALERT: report.alerts, WARN: report.warns, INFO: report.infos }} />
          <ChevronRight size={16} aria-hidden />
        </>
      )}
    </button>
  );
}

export function Overview() {
  const { t, lang, num } = useI18n();
  const nav = useNav();
  const { reports, quarantineCount, triage, scan, runTriage, db } = useStore();
  const system = reports?.find((r) => r.kind === "triage");
  const files = reports?.find((r) => r.kind === "file_scan");
  const latest = [system, files];
  const alert = latest.find((r) => r && r.alerts > 0);
  const review = alert ?? latest.find((r) => r && r.warns > 0);
  const state = alert ? "alert" : review ? "warn" : system || files ? "clean" : "ready";
  const [heading, description] = ({
    alert: ["overview.statusAttention", "overview.statusAttentionText"],
    warn: ["overview.warning", "overview.warningText"],
    clean: ["overview.statusOk", "overview.statusOkText"],
    ready: ["overview.statusUnknown", "overview.statusUnknownText"],
  } as const)[state];
  return (
    <div className="overview">
      <div className="page-head row between">
        <h1>{t("overview.title")}</h1>
        <button className="link vault" onClick={() => nav("quarantine")}>
          <ShieldAlert size={16} aria-hidden />
          {t("overview.quarantine")} · {num(quarantineCount)} {filesWord(quarantineCount, lang)}
          <ChevronRight size={14} aria-hidden />
        </button>
      </div>
      <section className={`status-panel ${state}`}>
        <StatusArt state={state} />
        <div className="status-copy">
          <h2 aria-live="polite">{reports ? t(heading) : t("overview.loading")}</h2>
          <p>
            {reports ? t(description) : t("overview.statusUnknownText")}
            {review && (
              <button className="link review" onClick={() => nav({ page: "reports", reportId: review.id })}>
                {t("overview.openReport")} <ArrowRight size={14} aria-hidden />
              </button>
            )}
          </p>
          {db?.stale && <p className="needs-update">{t("overview.statusDb")}</p>}
          <div className="row">
            <button
              className="btn primary"
              onClick={() => {
                if (!triage.running) runTriage(false);
                nav("triage");
              }}
            >
              {triage.running ? <Loader2 size={16} className="spin" /> : <Activity size={17} aria-hidden />}
              {triage.running ? t("triage.running") : t("overview.system")}
            </button>
            <button className="btn" onClick={() => nav("scan")}>
              {scan.running ? <Loader2 size={16} className="spin" /> : <FileSearch size={16} aria-hidden />}
              {scan.running ? t("triage.running") : t("overview.files")}
            </button>
          </div>
        </div>
      </section>
      <div className="section-head">
        <h2>{t("overview.history")}</h2>
        <button className="link" onClick={() => nav("reports")}>
          {t("nav.reports")} <ArrowRight size={15} aria-hidden />
        </button>
      </div>
      <div className="overview-list">
        {reports ? (
          <>
            <RecentCheck Icon={Activity} title={t("overview.triage.title")} report={system} />
            <RecentCheck Icon={FileSearch} title={t("overview.scan.title")} report={files} />
          </>
        ) : <div className="muted loading">{t("overview.loading")}</div>}
      </div>
      <div className="section-head"><h2>{t("overview.rules")}</h2></div>
      <div className="overview-list">
        <DbCard />
        <SigmaCard />
      </div>
    </div>
  );
}
