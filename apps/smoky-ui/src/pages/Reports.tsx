import { useEffect, useMemo, useRef, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { Activity, ArrowLeft, Check, FileDown, FileSearch, Loader2, ScrollText, Search, Trash2 } from "lucide-react";
import { api, counts, errorText, type Report, type ReportEntry } from "../api";
import { ConfirmDialog, Counts, ErrorLine, FindingList, LinkButton, problemsText } from "../components";
import { formatDate, reportKindKey, useI18n } from "../i18n";
import { reportHtml } from "../reportHtml";
import { useStore } from "../store";
import { ScanFindings } from "./Scan";

function ReportTitle({ r }: { r: ReportEntry }) {
  const { t, lang } = useI18n();
  const kind = t(reportKindKey(r.kind));
  const summary = r.alerts || r.warns ? problemsText({ ALERT: r.alerts, WARN: r.warns }, lang) : t("reports.clean");
  return (
    <>
      <span>
        {kind} · {summary}
      </span>
      <span className="muted small">
        {formatDate(r.started, lang)}
        {r.targets.length > 0 && ` · ${r.targets.slice(0, 2).join(", ")}${r.targets.length > 2 ? ` +${r.targets.length - 2}` : ""}`}
      </span>
    </>
  );
}

export function Reports({ openId }: { openId?: string }) {
  const i18n = useI18n();
  const { t, lang } = i18n;
  const { reports, refreshReports, settings } = useStore();
  const [savedTo, setSavedTo] = useState<string | null>(null);

  const saveHtml = async (entry: ReportEntry, report: Report) => {
    setErr(null);
    setSavedTo(null);
    const to = await save({
      defaultPath: `smoky-${entry.id}.html`,
      filters: [{ name: "HTML", extensions: ["html"] }],
    }).catch(() => null);
    if (!to) return;
    try {
      await api.reportSaveHtml(to, reportHtml(report, entry.kind, i18n, settings));
      setSavedTo(to);
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const [open, setOpen] = useState<{ entry: ReportEntry; report: Report } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<"all" | ReportEntry["kind"]>("all");
  const [toDelete, setToDelete] = useState<ReportEntry | null>(null);

  useEffect(refreshReports, [refreshReports]);

  const show = async (entry: ReportEntry) => {
    setErr(null);
    try {
      setOpen({ entry, report: await api.reportLoad(entry.id) });
    } catch (e) {
      setErr(errorText(e));
    }
  };

  // Переход с Обзора или из уведомления сразу к отчёту. Окно могло уже
  // стоять на «Отчётах» со старым списком: обновить его и открыть, когда
  // отчёт в нём появится (один раз на id).
  const opened = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (openId && opened.current !== openId) refreshReports();
  }, [openId, refreshReports]);
  useEffect(() => {
    if (!openId || !reports || opened.current === openId) return;
    const entry = reports.find((r) => r.id === openId);
    if (entry) {
      opened.current = openId;
      show(entry);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openId, reports]);

  const del = async (r: ReportEntry) => {
    setToDelete(null);
    try {
      await api.reportDelete(r.id);
      if (open?.entry.id === r.id) setOpen(null);
    } catch (e) {
      setErr(errorText(e));
    }
    refreshReports();
  };

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (reports ?? []).filter(
      (r) =>
        (kind === "all" || r.kind === kind) &&
        (!q ||
          r.targets.some((x) => x.toLowerCase().includes(q)) ||
          formatDate(r.started, lang).toLowerCase().includes(q)),
    );
  }, [reports, query, kind, lang]);

  const dialog = toDelete && (
    <ConfirmDialog
      title={t("reports.confirmDeleteTitle")}
      confirm={t("reports.delete")}
      danger
      onConfirm={() => del(toDelete)}
      onCancel={() => setToDelete(null)}
    >
      <p>{t("reports.confirmDeleteText")}</p>
    </ConfirmDialog>
  );

  if (open) {
    const title = t(reportKindKey(open.entry.kind));
    const c = counts(open.report.findings);
    return (
      <>
        <div className="page-head">
          <div className="row between" style={{ marginBottom: 12 }}>
            <button className="btn ghost sm" onClick={() => { setOpen(null); setSavedTo(null); }}>
              <ArrowLeft size={14} /> {t("reports.back")}
            </button>
            <div className="row" style={{ gap: 8 }}>
              <button
                className="btn sm"
                onClick={() => saveHtml(open.entry, open.report)}
                title={t("reports.saveHtmlHint")}
              >
                <FileDown size={14} /> {t("reports.saveHtml")}
              </button>
              <button className="btn ghost sm danger" onClick={() => setToDelete(open.entry)}>
                <Trash2 size={14} /> {t("reports.delete")}
              </button>
            </div>
          </div>
          {savedTo && (
            <div className="stack" style={{ gap: 4, marginBottom: 12 }} aria-live="polite">
              <p className="small row" style={{ gap: 6, margin: 0 }}>
                <Check size={14} /> {t("reports.savedHtml")}:{" "}
                <LinkButton onClick={() => revealItemInDir(savedTo).catch(() => {})}>
                  <span className="mono">{savedTo}</span>
                </LinkButton>
              </p>
              <p className="muted small" style={{ margin: 0 }}>
                {t("reports.saveHtmlHint")}
              </p>
            </div>
          )}
          <h1>
            {title} · {c.ALERT || c.WARN ? problemsText(c, lang) : t("reports.clean")}
          </h1>
          <p>
            {formatDate(open.report.started, lang)} · {open.report.system.computer_name} · smoky {open.report.smoky_version}
          </p>
          {open.report.targets && open.report.targets.length > 0 && (
            <p className="mono small path">{open.report.targets.join(" · ")}</p>
          )}
        </div>
        <div className="stack">
          {open.entry.kind === "file_scan" ? (
            <ScanFindings report={open.report} reportPath={open.entry.path} />
          ) : (
            <FindingList findings={open.report.findings} reportPath={open.entry.path} />
          )}
        </div>
        {dialog}
      </>
    );
  }

  return (
    <>
      <div className="page-head">
        <h1>{t("reports.title")}</h1>
        <p>{t("reports.subtitle")}</p>
      </div>
      <ErrorLine text={err} />
      {reports === null ? (
        <div className="card row muted">
          <Loader2 size={16} className="spin" /> {t("reports.loading")}
        </div>
      ) : reports.length === 0 ? (
        <div className="card muted">{t("reports.empty")}</div>
      ) : (
        <div className="stack">
          <div className="row">
            <div className="search">
              <Search size={14} aria-hidden />
              <input
                className="input"
                type="search"
                placeholder={t("reports.search")}
                aria-label={t("reports.search")}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="filters" role="group">
              {(["all", "triage", "file_scan", "log_scan"] as const).map((k) => (
                <button key={k} className={kind === k ? "on" : ""} aria-pressed={kind === k} onClick={() => setKind(k)}>
                  {k === "all" ? t("reports.all") : t(reportKindKey(k))}
                </button>
              ))}
            </div>
          </div>
          {shown.length === 0 ? (
            <div className="card muted">{t("reports.nothing")}</div>
          ) : (
            <div className="list">
              {shown.map((r) => (
                <div className="item" key={r.id}>
                  <button className="item-main" onClick={() => show(r)}>
                    {r.kind === "triage" ? (
                      <Activity size={18} className="muted" aria-hidden />
                    ) : r.kind === "log_scan" ? (
                      <ScrollText size={18} className="muted" aria-hidden />
                    ) : (
                      <FileSearch size={18} className="muted" aria-hidden />
                    )}
                    <span className="grow stack" style={{ gap: 2 }}>
                      <ReportTitle r={r} />
                    </span>
                    <Counts c={{ ALERT: r.alerts, WARN: r.warns, INFO: r.infos }} />
                  </button>
                  <button
                    className="btn sm ghost danger"
                    onClick={() => setToDelete(r)}
                    aria-label={t("reports.delete")}
                    title={t("reports.delete")}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      {dialog}
    </>
  );
}
