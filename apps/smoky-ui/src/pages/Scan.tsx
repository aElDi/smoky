import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { File, Files, FilePlus, FolderPlus, Loader2, Play, ShieldCheck, ShieldX, Square, Trash2, TriangleAlert, X } from "lucide-react";
import {
  counts,
  detectionsOf,
  isDetection,
  maxSeverity,
  quarantinedOf,
  skippedOf,
  type Report,
} from "../api";
import { DbStaleBanner, DetectionItem, ErrorLine, FindingList, LinkButton, LookupBar, Progress, problemsText } from "../components";
import { filesWord, formatBytes, formatDuration, useI18n } from "../i18n";
import { useStore } from "../store";

/** Длинный путь: начало и конец видны, середина — «…». */
function truncateMiddle(s: string, max = 90): string {
  if (s.length <= max) return s;
  const half = Math.floor((max - 1) / 2);
  return `${s.slice(0, half)}…${s.slice(s.length - half)}`;
}

/** Найденное в отчёте проверки файлов: обнаружения и журнал. Общее для
 *  экрана проверки и открытого отчёта. */
export function ScanFindings({ report, reportPath }: { report: Report; reportPath?: string }) {
  const { t } = useI18n();
  const detections = detectionsOf(report);
  const quarantined = quarantinedOf(report);
  const other = report.findings.filter((f) => !isDetection(f));
  return (
    <>
      {detections.length > 0 && <LookupBar hashes={detections.map((d) => d.sha256)} />}
      {detections.map((d) => (
        <DetectionItem key={d.path} d={d} quarantineId={quarantined[d.path]} />
      ))}
      {other.length > 0 && (
        <section className="stack" style={{ gap: 8 }}>
          <h3 className="section-title">{t("scan.messages")}</h3>
          <FindingList findings={other} reportPath={reportPath} plain />
        </section>
      )}
    </>
  );
}

function ScanSummaryCard() {
  const { t, lang, num } = useI18n();
  const { scan, db } = useStore();
  const [showSkipped, setShowSkipped] = useState(false);
  const r = scan.result;
  if (!r) return null;
  const detections = detectionsOf(r.report);
  const moved = Object.keys(quarantinedOf(r.report)).length;
  const sev = maxSeverity(detections);
  const c = counts(detections);
  const skipped = skippedOf(r.report);

  let icon = <ShieldCheck size={24} />;
  let cls = "clean";
  let title = t("scan.clean");
  if (r.cancelled) {
    icon = <TriangleAlert size={24} />;
    cls = "warn";
    title = t("scan.cancelledTitle");
  } else if (sev === "ALERT" || sev === "WARN") {
    icon = sev === "ALERT" ? <ShieldX size={24} /> : <TriangleAlert size={24} />;
    cls = sev === "ALERT" ? "bad" : "warn";
    const parts = [problemsText(c, lang)];
    if (moved) parts.push(t("scan.movedPart", { n: num(moved) }));
    title = t("scan.found", { parts: parts.join(", ") });
  } else if (db?.builtin_only) {
    cls = "warn";
    icon = <TriangleAlert size={24} />;
  }

  return (
    <div className="card big-result" role="status">
      <div className={`icon ${cls}`} aria-hidden>
        {icon}
      </div>
      <div className="grow">
        <h2>{title}</h2>
        {r.cancelled && (
          <div className="small" style={{ color: "var(--warn)", marginTop: 4 }}>
            {scan.total
              ? t("scan.cancelledText", { done: num(r.files_scanned), total: num(scan.total) })
              : t("scan.cancelledTextNoTotal")}
          </div>
        )}
        {r.cancelled && (c.ALERT > 0 || c.WARN > 0) && (
          <div className="small" style={{ marginTop: 4 }}>
            {t("scan.found", { parts: problemsText(c, lang) })}
          </div>
        )}
        {!r.cancelled && db?.builtin_only && (
          <div className="small" style={{ color: "var(--warn)", marginTop: 4 }}>
            {t("scan.builtinOnly")}
          </div>
        )}
        {!r.cancelled && sev === "WARN" && <div className="small muted" style={{ marginTop: 4 }}>{t("scan.warnNote")}</div>}
        <div className="muted small" style={{ marginTop: 4 }}>
          {t("scan.scanned", {
            n: num(r.files_scanned),
            files: filesWord(r.files_scanned, lang),
            size: formatBytes(r.bytes_scanned, lang),
          })}
          {r.skipped > 0 && (
            <>
              {" · "}
              <LinkButton onClick={() => setShowSkipped(!showSkipped)}>{t("scan.skipped", { n: num(r.skipped) })}</LinkButton>
            </>
          )}
        </div>
        {showSkipped && skipped.length > 0 && (
          <div className="skipped" aria-label={t("scan.skippedTitle")}>
            {skipped.map((s) => (
              <div key={s.path} className="small">
                <span className="mono path">{s.path}</span> <span className="muted">— {s.reason}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function ScanProgress() {
  const { t, num } = useI18n();
  const { scan, settings } = useStore();
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);
  const p = scan.progress;
  // Встроенный движок ClamAV проверяет вместе с YARA, за один проход
  const builtin = !!settings?.clamav.builtin;
  const stages = settings?.clamav.enabled && !builtin ? 2 : 1;
  const stage = p?.engine === "ClamAV" && !builtin ? 2 : 1;
  const elapsed = scan.startedAt ? formatDuration(now - scan.startedAt) : "";
  return (
    <div className="stack" style={{ gap: 8 }}>
      <Progress value={p && p.total ? p.done / p.total : 0} indeterminate={!p || (p.engine === "ClamAV" && !p.file)} label={t("scan.start")} />
      <div className="row between small muted">
        <span aria-live="polite">
          {p ? t("scan.stage", { n: stage, total: Math.max(stages, stage), engine: p.engine }) : "…"}
          {p && p.total ? ` · ${num(p.done)} / ${num(p.total)}` : ""}
        </span>
        <span>{elapsed && t("scan.elapsed", { time: elapsed })}</span>
      </div>
      <div className="muted small mono nowrap" title={p?.file}>
        {p?.engine === "ClamAV" && !p.file ? t("scan.clamLoading") : p ? truncateMiddle(p.file) : ""}
      </div>
    </div>
  );
}

export function Scan() {
  const { t } = useI18n();
  const { info, scan, addTargets, setTargets, setScanQuarantine, runScan, cancelScan } = useStore();
  const [over, setOver] = useState(false);
  const [dropBusy, setDropBusy] = useState(false);
  const running = scan.running;

  useEffect(() => {
    const p = getCurrentWebview().onDragDropEvent((e) => {
      if (e.payload.type === "over" || e.payload.type === "enter") setOver(true);
      else if (e.payload.type === "leave") setOver(false);
      else if (e.payload.type === "drop") {
        setOver(false);
        if (!e.payload.paths.length) return;
        if (running) {
          setDropBusy(true);
          window.setTimeout(() => setDropBusy(false), 3000);
        } else addTargets(e.payload.paths);
      }
    });
    return () => {
      p.then((f) => f());
    };
  }, [addTargets, running]);

  const pick = async (directory: boolean) => {
    const sel = await open({ multiple: true, directory });
    if (!sel) return;
    addTargets(Array.isArray(sel) ? sel : [sel]);
  };

  const r = scan.result;

  const actions = (
    <div className="row">
      <button className="btn" onClick={() => pick(false)} disabled={running}>
        <FilePlus size={15} /> {t("scan.addFiles")}
      </button>
      <button className="btn" onClick={() => pick(true)} disabled={running}>
        <FolderPlus size={15} /> {t("scan.addFolder")}
      </button>
      {scan.targets.length > 0 && (
        <button className="btn ghost" onClick={() => setTargets([])} disabled={running}>
          <Trash2 size={15} /> {t("scan.clear")}
        </button>
      )}
    </div>
  );

  return (
    <>
      <div className="page-head">
        <h1>{t("scan.title")}</h1>
        <p>{t("scan.subtitle")}</p>
      </div>
      <DbStaleBanner />
      <div className="stack">
        <div className="card stack">
          {scan.targets.length > 0 && actions}
          {scan.targets.length === 0 ? (
            <div className={`dropzone ${over ? "over" : ""}`}>
              <Files size={36} strokeWidth={1.4} aria-hidden />
              {!info?.is_admin && <strong>{over ? t("scan.drop") : t("scan.empty")}</strong>}
              {actions}
              {!over && info?.is_admin && <div className="small muted">{t("scan.dropAdmin")}</div>}
            </div>
          ) : (
            <div className={`targets ${over && !running ? "dropzone over" : ""}`}>
              {scan.targets.map((p) => (
                <div className="t" key={p}>
                  <File size={14} className="muted" aria-hidden />
                  <span className="path mono">{p}</span>
                  {!running && (
                    <button
                      onClick={() => setTargets(scan.targets.filter((x) => x !== p))}
                      aria-label={`${t("scan.remove")}: ${p}`}
                      title={t("scan.remove")}
                    >
                      <X size={14} />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
          {dropBusy && (
            <div className="small" style={{ color: "var(--warn)" }} role="status">
              {t("scan.dropBusy")}
            </div>
          )}

          <div className="row between">
            <label className="check">
              <input
                type="checkbox"
                checked={scan.quarantine}
                onChange={(e) => setScanQuarantine(e.target.checked)}
                disabled={running}
              />
              {t("scan.quarantine")}
            </label>
            {running ? (
              <button className="btn" onClick={cancelScan} disabled={scan.cancelling}>
                {scan.cancelling ? <Loader2 size={13} className="spin" /> : <Square size={13} />}
                {scan.cancelling ? t("scan.cancelling") : t("scan.cancel")}
              </button>
            ) : (
              <button className="btn primary" onClick={runScan} disabled={scan.targets.length === 0}>
                <Play size={15} /> {t("scan.start")}
              </button>
            )}
          </div>

          {running && <ScanProgress />}
          <ErrorLine text={scan.error} />
        </div>

        {r && (
          <>
            <ScanSummaryCard />
            <ScanFindings report={r.report} reportPath={r.report_path} />
          </>
        )}
      </div>
    </>
  );
}
