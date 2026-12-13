import { useEffect, useState } from "react";
import { Activity, Database, FileSearch, Loader2, RefreshCw, ScrollText, ShieldAlert, ShieldCheck, ShieldX, TriangleAlert } from "lucide-react";
import { api, errorText, on, type ReportEntry, type SigmaStatus } from "../api";
import { Counts, ErrorLine } from "../components";
import { filesWord, formatDate, formatDay, plural, useI18n } from "../i18n";
import { useNav } from "../nav";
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
    <div className="card stack">
      <div className="row between">
        <h3 className="row">
          <Database size={16} aria-hidden /> {t("overview.db")}
        </h3>
        {db && !db.builtin_only && (
          <span className="pill tag">
            {db.package} · {db.version}
          </span>
        )}
      </div>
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
    <div className="card stack">
      <div className="row between">
        <h3 className="row">
          <ScrollText size={16} aria-hidden /> {t("db.sigma")}
        </h3>
        {st?.tag && (
          <span className="pill tag">
            {st.package} · {st.tag}
          </span>
        )}
      </div>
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
  );
}

/** Общее состояние: по последним отчётам и свежести базы. */
function StatusCard({ lastTriage, lastScan }: { lastTriage?: ReportEntry; lastScan?: ReportEntry }) {
  const { t } = useI18n();
  const nav = useNav();
  const { db } = useStore();
  const latest = [lastTriage, lastScan].filter(Boolean) as ReportEntry[];
  const bad = latest.find((r) => r.alerts > 0);
  const warn = !bad && latest.some((r) => r.warns > 0);
  const state = latest.length === 0 ? "unknown" : bad ? "bad" : "ok";
  const icon =
    state === "bad" ? <ShieldX size={24} /> : state === "unknown" ? <TriangleAlert size={24} /> : <ShieldCheck size={24} />;
  return (
    <div className="card big-result">
      <div className={`icon ${state === "bad" ? "bad" : state === "unknown" || warn ? "warn" : "clean"}`} aria-hidden>
        {icon}
      </div>
      <div className="grow">
        <h2>
          {state === "bad"
            ? t("overview.statusAttention")
            : state === "unknown"
              ? t("overview.statusUnknown")
              : t("overview.statusOk")}
        </h2>
        <div className="muted small">
          {state === "bad"
            ? t("overview.statusAttentionText")
            : state === "unknown"
              ? t("overview.statusUnknownText")
              : t("overview.statusOkText")}
        </div>
        {db?.stale && <div className="small" style={{ color: "var(--warn)", marginTop: 4 }}>{t("overview.statusDb")}</div>}
      </div>
      {bad && (
        <button className="btn primary" onClick={() => nav({ page: "reports", reportId: bad.id })}>
          {t("overview.openReport")}
        </button>
      )}
    </div>
  );
}

function LastCard({ title, r }: { title: string; r?: ReportEntry }) {
  const { t, lang } = useI18n();
  const nav = useNav();
  if (!r)
    return (
      <div className="card stack">
        <h3>{title}</h3>
        <div className="muted">{t("overview.never")}</div>
      </div>
    );
  return (
    <button className="card stack card-btn" onClick={() => nav({ page: "reports", reportId: r.id })} title={t("overview.openReport")}>
      <h3>{title}</h3>
      <span className="muted small">{formatDate(r.started, lang)}</span>
      <Counts c={{ ALERT: r.alerts, WARN: r.warns, INFO: r.infos }} />
    </button>
  );
}

export function Overview() {
  const { t, lang, num } = useI18n();
  const nav = useNav();
  const { reports, quarantineCount, triage, scan, runTriage } = useStore();
  const lastTriage = reports?.find((r) => r.kind === "triage");
  const lastScan = reports?.find((r) => r.kind === "file_scan");

  return (
    <>
      <div className="page-head">
        <h1>{t("overview.title")}</h1>
        <p>{t("overview.subtitle")}</p>
      </div>
      <div className="stack">
        {reports && <StatusCard lastTriage={lastTriage} lastScan={lastScan} />}
        <div className="grid2">
          <div className="card action-card">
            <div className="icon" aria-hidden>
              <Activity size={22} />
            </div>
            <div>
              <h3>{t("overview.triage.title")}</h3>
              <div className="muted">{t("overview.triage.text")}</div>
            </div>
            <div className="row">
              <button
                className="btn primary"
                onClick={() => {
                  if (!triage.running) runTriage(false);
                  nav("triage");
                }}
              >
                {triage.running ? <Loader2 size={15} className="spin" /> : null}
                {triage.running ? t("triage.running") : t("overview.run")}
              </button>
            </div>
          </div>
          <div className="card action-card">
            <div className="icon" aria-hidden>
              <FileSearch size={22} />
            </div>
            <div>
              <h3>{t("overview.scan.title")}</h3>
              <div className="muted">{t("overview.scan.text")}</div>
            </div>
            <div className="row">
              <button className="btn primary" onClick={() => nav("scan")}>
                {scan.running ? <Loader2 size={15} className="spin" /> : null}
                {scan.running ? t("triage.running") : t("overview.open")}
              </button>
            </div>
          </div>
        </div>

        <div className="grid3">
          <LastCard title={t("overview.lastTriage")} r={lastTriage} />
          <LastCard title={t("overview.lastScan")} r={lastScan} />
          <button className="card stack card-btn" onClick={() => nav("quarantine")}>
            <h3 className="row">
              <ShieldAlert size={16} aria-hidden /> {t("overview.quarantine")}
            </h3>
            <span className="big-num">
              {num(quarantineCount)} <span className="muted small">{filesWord(quarantineCount, lang)}</span>
            </span>
          </button>
        </div>

        <DbCard />
        <SigmaCard />
      </div>
    </>
  );
}
