// Общие компоненты: заголовок окна, уровни, список находок, найденные
// файлы, окно подтверждения.
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { openUrl, revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  Check,
  CircleAlert,
  CircleCheck,
  ChevronDown,
  ChevronRight,
  Copy,
  DatabaseZap,
  ExternalLink,
  Info,
  TriangleAlert,
  Flag,
  FolderOpen,
  Globe,
  Loader2,
  Minus,
  RefreshCw,
  ShieldCheck,
  Square,
  X,
} from "lucide-react";
import logo from "./assets/logo.png";
import {
  api,
  counts,
  errorText,
  hasKeys,
  groupItems,
  isTrusted,
  itemLabel,
  itemTrustKey,
  nothingFoundLast,
  pathOf,
  splitTrusted,
  trustKey,
  type Detection,
  type Finding,
  type Severity,
  type Verdict,
} from "./api";
import { formatBytes, formatDay, plural, useI18n, type I18n } from "./i18n";
import { useNav } from "./nav";
import { useStore } from "./store";

/** Хост из адреса загрузки; пусто — адреса нет или он не разбирается. */
function urlHost(url?: string): string {
  if (!url) return "";
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

export function TitleBar() {
  const { t } = useI18n();
  const win = getCurrentWindow();
  return (
    <div className="titlebar">
      <div className="drag" data-tauri-drag-region>
        <img src={logo} alt="" data-tauri-drag-region />
        <span data-tauri-drag-region>smoky</span>
      </div>
      <div className="winbtns">
        <button onClick={() => win.minimize()} aria-label={t("win.minimize")} title={t("win.minimize")}>
          <Minus size={15} />
        </button>
        <button onClick={() => win.toggleMaximize()} aria-label={t("win.maximize")} title={t("win.maximize")}>
          <Square size={12} />
        </button>
        <button className="close" onClick={() => win.close()} aria-label={t("win.close")} title={t("win.close")}>
          <X size={16} />
        </button>
      </div>
    </div>
  );
}

/** Ссылка, которая открывает внешний адрес или выполняет действие. Это
 *  кнопка: доступна с клавиатуры. */
export function LinkButton({
  onClick,
  href,
  children,
  className = "",
  title,
}: {
  onClick?: () => void;
  href?: string;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <button
      type="button"
      className={`link ${className}`}
      title={title ?? href}
      onClick={() => (href ? openUrl(href).catch(() => {}) : onClick?.())}
    >
      {children}
    </button>
  );
}

const SEV_ICON = { ALERT: CircleAlert, WARN: TriangleAlert, INFO: Info, clean: CircleCheck } as const;

/** Значок уровня в плашке: вместо цветной точки — форма, различимая и без цвета. */
export function SevIcon({ sev }: { sev: keyof typeof SEV_ICON }) {
  const Icon = SEV_ICON[sev];
  return <Icon size={13} strokeWidth={2.4} className="pill-icon" aria-hidden />;
}

export function SevPill({ sev }: { sev: Severity }) {
  const { t } = useI18n();
  return (
    <span className={`pill ${sev}`}>
      <SevIcon sev={sev} />
      {t(`sev.${sev}`)}
    </span>
  );
}

export function Counts({ c }: { c: { ALERT: number; WARN: number; INFO: number } }) {
  const { t, num } = useI18n();
  return (
    <div className="counts">
      {c.ALERT > 0 && (
        <span className="pill ALERT">
          <SevIcon sev="ALERT" />
          {num(c.ALERT)} · {t("sev.ALERT")}
        </span>
      )}
      {c.WARN > 0 && (
        <span className="pill WARN">
          <SevIcon sev="WARN" />
          {num(c.WARN)} · {t("sev.WARN")}
        </span>
      )}
      <span className="pill INFO">
        <SevIcon sev="INFO" />
        {num(c.INFO)} · {t("sev.INFO")}
      </span>
    </div>
  );
}

/** «1 угроза и 2 предупреждения». */
export function problemsText(c: { ALERT: number; WARN: number }, lang: "en" | "ru"): string {
  const parts: string[] = [];
  if (c.ALERT) parts.push(`${c.ALERT} ${plural(c.ALERT, "threat", lang)}`);
  if (c.WARN) parts.push(`${c.WARN} ${plural(c.WARN, "warning", lang)}`);
  return parts.join(lang === "ru" ? " и " : " and ");
}

export function Progress({ value, indeterminate, label }: { value?: number; indeterminate?: boolean; label: string }) {
  const pct = Math.round((value ?? 0) * 100);
  return (
    <div
      className={`progress ${indeterminate ? "indeterminate" : ""}`}
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={indeterminate ? undefined : pct}
    >
      <div style={{ width: `${pct}%` }} />
    </div>
  );
}

/** Короткая отметка «✓ Сохранено», которая сама исчезает. */
export function SavedMark({ show }: { show: number }) {
  const { t } = useI18n();
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    if (!show) return;
    setVisible(true);
    const id = window.setTimeout(() => setVisible(false), 2000);
    return () => window.clearTimeout(id);
  }, [show]);
  return (
    <span className="small saved" aria-live="polite">
      {visible && (
        <>
          <Check size={13} /> {t("settings.saved")}
        </>
      )}
    </span>
  );
}

/** Строка ошибки, которую озвучивает экранный диктор. */
export function ErrorLine({ text }: { text: string | null | undefined }) {
  const { te } = useI18n();
  return (
    <div className="error-text small" role="alert">
      {text ? te(text) : null}
    </div>
  );
}

/** Модальное окно подтверждения. Фокус — на «Отмена», Esc закрывает. */
export function ConfirmDialog({
  title,
  children,
  confirm,
  danger,
  onConfirm,
  onCancel,
}: {
  title: string;
  children?: ReactNode;
  confirm: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const onCancelRef = useRef(onCancel);
  onCancelRef.current = onCancel;
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    cancelRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancelRef.current();
      // Фокус не уходит из окна
      if (e.key === "Tab" && boxRef.current) {
        const items = boxRef.current.querySelectorAll<HTMLElement>("button, a[href], input, select");
        if (!items.length) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          last.focus();
          e.preventDefault();
        } else if (!e.shiftKey && document.activeElement === last) {
          first.focus();
          e.preventDefault();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      prev?.focus?.();
    };
  }, []);
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onCancel()}>
      <div className="modal" role="alertdialog" aria-modal="true" aria-labelledby={`${id}-t`} ref={boxRef}>
        <h2 id={`${id}-t`}>{title}</h2>
        {children && <div className="modal-body">{children}</div>}
        <div className="row modal-actions">
          <button className={`btn ${danger ? "danger solid" : "primary"}`} onClick={onConfirm}>
            {confirm}
          </button>
          <button className="btn" ref={cancelRef} onClick={onCancel}>
            {t("common.cancel")}
          </button>
        </div>
      </div>
    </div>
  );
}

/** Форма «False positive» на GitHub, заполненная тем, что не раскрывает
 *  ничего личного: версия, правило, хэш файла. Пути, имена пользователя и
 *  компьютера не передаются; отправляет форму сам пользователь. Только для
 *  находок по правилам: YARA и ClamAV (файлы, память) и Sigma. */
export function falsePositiveUrl(f: Finding, version: string): string | null {
  if (f.severity === "INFO") return null;
  const d = f.data as Record<string, unknown> | null | undefined;
  if (!d || Array.isArray(d)) return null;
  const top = Array.isArray(d.matches) ? (d.matches[0] as { rule?: unknown } | undefined) : undefined;
  let rule = "";
  let sha256 = "";
  if ((f.category === "File Scan" || f.category === "Memory Scan") && typeof top?.rule === "string") {
    rule = top.rule;
    if (typeof d.sha256 === "string") sha256 = d.sha256;
  } else if (typeof d.rule_id === "string") {
    rule = d.rule_id;
  }
  return rule ? fpFormUrl(rule, sha256, version) : null;
}

function fpFormUrl(rule: string, sha256: string, version: string): string {
  const q = new URLSearchParams({ template: "false-positive.yml", title: `False positive: ${rule}`, version, rule });
  if (sha256) q.set("sha256", sha256);
  return `https://github.com/digital-bombyx/smoky/issues/new?${q}`;
}

function ReportFpButton({ url }: { url: string }) {
  const { t } = useI18n();
  return (
    <button className="btn sm ghost" title={t("findings.reportFpHint")} onClick={() => openUrl(url).catch(() => {})}>
      <Flag size={14} aria-hidden /> {t("findings.reportFp")}
    </button>
  );
}

function mitreUrl(id: string) {
  const [tech, sub] = id.split(".");
  return `https://attack.mitre.org/techniques/${tech}/${sub ? sub + "/" : ""}`;
}

/** Текст находки: служебные сообщения бэкенда собираем на языке интерфейса. */
export function findingText(f: Finding, i: Pick<I18n, "t" | "num">): string {
  const { t, num } = i;
  const d = f.data as Record<string, unknown> | null | undefined;
  if (f.category === "Quarantine" && d && typeof d.path === "string") {
    if (typeof d.quarantine_id === "string") return t("scan.movedToQ", { path: d.path });
    if (typeof d.error === "string") return t("scan.qFailed", { path: d.path, error: d.error });
  }
  if (f.category === "File Scan" && d && typeof d.trusted_skipped === "number") {
    return t("scan.trustedSkipped", { n: num(d.trusted_skipped) });
  }
  return f.message;
}

function useFindingText() {
  const i = useI18n();
  return (f: Finding): string => findingText(f, i);
}

function FindingItem({ f }: { f: Finding }) {
  const { t, tCat, explain, tMitre } = useI18n();
  const { settings, setTrusted, info } = useStore();
  const text = useFindingText();
  const [open, setOpen] = useState(false);
  const [tech, setTech] = useState(false);
  const bodyId = useId();
  const ex = explain(f.category);
  const hasData = f.data != null && !(Array.isArray(f.data) && f.data.length === 0);
  const expandable = f.severity !== "INFO" || hasData || (f.mitre?.length ?? 0) > 0;
  const path = pathOf(f);
  const trusted = isTrusted(f, settings);
  const msg = text(f);
  // Групповая находка: доверие — к каждому элементу, а не ко всей группе
  const items = groupItems(f);
  const itemKeys = new Set((settings?.trusted ?? []).map((x) => x.key));
  const itemTrust = (i: unknown) => ({ key: itemTrustKey(f.category, i), label: `${tCat(f.category)}: ${itemLabel(i)}` });
  const canTrust = f.severity !== "INFO";
  const fpUrl = info ? falsePositiveUrl(f, info.version) : null;
  return (
    <div className={`finding ${f.severity}`}>
      {expandable ? (
        <button
          type="button"
          className="head"
          aria-expanded={open}
          aria-controls={bodyId}
          onClick={() => setOpen(!open)}
        >
          <SevPill sev={f.severity} />
          <span className="msg">
            <span className="cat">{tCat(f.category)}</span>
            <span className="text">{msg}</span>
          </span>
          {open ? <ChevronDown size={16} aria-hidden /> : <ChevronRight size={16} aria-hidden />}
        </button>
      ) : (
        <div className="head static">
          <SevPill sev={f.severity} />
          <span className="msg">
            <span className="cat">{tCat(f.category)}</span>
            <span className="text">{msg}</span>
          </span>
        </div>
      )}
      {open && expandable && (
        <div className="body" id={bodyId}>
          {(ex.what || ex.todo) && (
            <dl className="explain">
              {ex.what && (
                <>
                  <dt>{t("findings.what")}</dt>
                  <dd>{ex.what}</dd>
                </>
              )}
              {ex.todo && f.severity !== "INFO" && (
                <>
                  <dt>{t("findings.todo")}</dt>
                  <dd>{ex.todo}</dd>
                </>
              )}
            </dl>
          )}
          {f.mitre && f.mitre.length > 0 && (
            <div className="mitre" aria-label={t("findings.mitre")}>
              {f.mitre.map((m) => (
                <LinkButton key={m} href={mitreUrl(m)} className="tag-link">
                  {m}
                  {tMitre(m) ? ` · ${tMitre(m)}` : ""} <ExternalLink size={11} aria-hidden />
                </LinkButton>
              ))}
            </div>
          )}
          {items && canTrust && (
            <ul className="group-items" aria-label={t("findings.items")}>
              {items.map((i, n) => {
                const on = itemKeys.has(itemTrustKey(f.category, i));
                return (
                  <li key={n}>
                    <span className="mono" title={itemLabel(i)}>
                      {itemLabel(i)}
                    </span>
                    <button
                      className="btn sm ghost"
                      title={on ? undefined : t("findings.trustItemHint")}
                      onClick={() => setTrusted(itemTrust(i), !on)}
                    >
                      <ShieldCheck size={14} /> {on ? t("findings.untrust") : t("findings.trust")}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
          <div className="row" style={{ gap: 8 }}>
            {path && (
              <button className="btn sm" onClick={() => revealItemInDir(path).catch(() => {})}>
                <FolderOpen size={14} /> {t("scan.openFolder")}
              </button>
            )}
            {canTrust && items && items.length > 1 && (
              <button
                className="btn sm ghost"
                title={trusted ? undefined : t("findings.trustAllHint")}
                onClick={() => setTrusted(items.map(itemTrust), !trusted)}
              >
                <ShieldCheck size={14} /> {trusted ? t("findings.untrustAll") : t("findings.trustAll")}
              </button>
            )}
            {canTrust && !items && (
              <button
                className="btn sm ghost"
                title={trusted ? undefined : t("findings.trustHint")}
                onClick={() => setTrusted({ key: trustKey(f), label: `${tCat(f.category)}: ${msg}` }, !trusted)}
              >
                <ShieldCheck size={14} /> {trusted ? t("findings.untrust") : t("findings.trust")}
              </button>
            )}
            {fpUrl && <ReportFpButton url={fpUrl} />}
            {hasData && (
              <button className="btn sm ghost" aria-expanded={tech} onClick={() => setTech(!tech)}>
                {tech ? <ChevronDown size={14} /> : <ChevronRight size={14} />} {t("findings.tech")}
              </button>
            )}
          </div>
          {tech && hasData && <pre className="data">{JSON.stringify(f.data, null, 2)}</pre>}
        </div>
      )}
    </div>
  );
}

/** Список находок с фильтром по уровню. Доверенные скрыты. */
export function FindingList({
  findings,
  reportPath,
  plain,
}: {
  findings: Finding[];
  reportPath?: string;
  /** Без фильтров по уровню — для служебного журнала. */
  plain?: boolean;
}) {
  const { t, num } = useI18n();
  const { settings } = useStore();
  const [filter, setFilter] = useState<Severity | "ALL">("ALL");
  const [showTrusted, setShowTrusted] = useState(false);
  const split = useMemo(() => splitTrusted(findings, settings), [findings, settings]);
  const trustedCount = split.trusted.length;
  const visible = useMemo(
    () => (showTrusted ? [...split.shown, ...split.trusted] : split.shown),
    [split, showTrusted],
  );
  const shown = useMemo(
    () => nothingFoundLast(filter === "ALL" ? visible : visible.filter((f) => f.severity === filter)),
    [visible, filter],
  );
  const c = counts(visible);
  const opts: (Severity | "ALL")[] = ["ALL", "ALERT", "WARN", "INFO"];
  return (
    <div>
      <div className="row between" style={{ marginBottom: 12 }}>
        {!plain ? (
          <div className="filters" role="group" aria-label={t("findings.filters")}>
            {opts.map((o) => (
              <button key={o} className={filter === o ? "on" : ""} aria-pressed={filter === o} onClick={() => setFilter(o)}>
                {o === "ALL" ? `${t("findings.filterAll")} ${num(visible.length)}` : `${t(`sev.${o}`)} ${num(c[o])}`}
              </button>
            ))}
          </div>
        ) : (
          <span />
        )}
        <div className="row" style={{ gap: 8 }}>
          {trustedCount > 0 && (
            <span className="muted small">
              {t("findings.trustedHidden", { n: num(trustedCount) })} ·{" "}
              <LinkButton onClick={() => setShowTrusted(!showTrusted)}>
                {showTrusted ? t("findings.hideTrusted") : t("findings.showTrusted")}
              </LinkButton>
            </span>
          )}
          {reportPath && (
            <button className="btn ghost sm" onClick={() => revealItemInDir(reportPath).catch(() => {})}>
              <FolderOpen size={14} /> {t("findings.showReport")}
            </button>
          )}
        </div>
      </div>
      {shown.length === 0 && <div className="muted">{t("findings.empty")}</div>}
      {shown.map((f, i) => (
        <FindingItem key={`${f.time}-${i}`} f={f} />
      ))}
    </div>
  );
}

/** Найденный сканером файл: карантин, хэш, репутация. */
export function DetectionItem({ d, quarantineId }: { d: Detection; quarantineId?: string }) {
  const { t, lang } = useI18n();
  const nav = useNav();
  const { refreshQuarantine, settings, setTrusted, info } = useStore();
  const [state, setState] = useState<"idle" | "busy" | "done">(quarantineId ? "done" : "idle");
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const trustK = `sha256:${d.sha256.toLowerCase()}`;
  const trusted = !!settings?.trusted.some((x) => x.key === trustK);
  const quarantine = async () => {
    setState("busy");
    setErr(null);
    try {
      await api.quarantineFile(
        d.path,
        d.matches.map((m) => m.rule),
        d.sha256 || undefined,
      );
      setState("done");
      refreshQuarantine();
    } catch (e) {
      setErr(errorText(e));
      setState("idle");
    }
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(d.sha256);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <div className={`finding ${d.severity}`}>
      <div className="head static">
        <SevPill sev={d.severity} />
        <div className="msg">
          <div className="text path mono">{d.path}</div>
          <div className="cat" style={{ marginTop: 4 }}>
            {formatBytes(d.size, lang)} · SHA-256 {d.sha256.slice(0, 16)}…{" "}
            <button className="icon-btn" onClick={copy} aria-label={t("scan.copyHash")} title={t("scan.copyHash")}>
              {copied ? <Check size={12} /> : <Copy size={12} />}
            </button>
            {copied && <span aria-live="polite"> {t("scan.copied")}</span>} ·{" "}
            {d.signature?.trusted ? `${t("scan.signedBy")} ${d.signature.signer}` : t("scan.unsigned")}
            {d.zone && d.zone.zone_id >= 3 && (
              <>
                {" · "}
                <span title={d.zone.host_url || d.zone.referrer_url || undefined}>
                  {t("scan.fromInternet")}
                  {urlHost(d.zone.host_url || d.zone.referrer_url) ? ` (${urlHost(d.zone.host_url || d.zone.referrer_url)})` : ""}
                </span>
              </>
            )}
          </div>
        </div>
        <div className="row" style={{ flexWrap: "nowrap" }}>
          {state !== "done" && (
            <button
              className="btn sm ghost"
              onClick={() => revealItemInDir(d.path).catch((e) => setErr(errorText(e)))}
              aria-label={t("scan.openFolder")}
              title={t("scan.openFolder")}
            >
              <FolderOpen size={14} />
            </button>
          )}
          {state === "done" ? (
            <>
              <span className="pill clean">
                <SevIcon sev="clean" />
                {t("scan.quarantined")}
              </span>
              <button className="btn sm ghost" onClick={() => nav("quarantine")}>
                {t("scan.openQuarantine")}
              </button>
            </>
          ) : (
            <button className="btn sm danger" onClick={quarantine} disabled={state !== "idle"}>
              {state === "busy" ? <Loader2 size={14} className="spin" /> : null}
              {t("scan.toQuarantine")}
            </button>
          )}
        </div>
      </div>
      <div className="body">
        <ReputationLine sha256={d.sha256} />
        {d.matches.map((m) => (
          <div key={`${m.namespace}:${m.rule}:${m.location ?? ""}`} className="small" style={{ marginBottom: 4 }}>
            <span className="pill tag" title={t("scan.score")} aria-label={`${t("scan.score")}: ${m.score}`}>
              {m.score}
            </span>{" "}
            {m.namespace === "ClamAV" && <span className="pill tag">ClamAV</span>}
            {m.namespace === "smoky-heuristics" && <span className="pill tag">{t("scan.heuristic")}</span>} <b>{m.rule}</b>
            {m.location && (
              <span>
                {" "}
                {t("scan.inArchive")} <code>{m.location}</code>
              </span>
            )}
            {m.description && <span className="muted"> — {m.description}</span>}
          </div>
        ))}
        {state !== "done" && (
          <div className="row" style={{ gap: 8, marginTop: 6 }}>
            <button
              className="btn sm ghost"
              title={trusted ? undefined : t("findings.trustHint")}
              onClick={() => setTrusted({ key: trustK, label: d.path }, !trusted)}
            >
              <ShieldCheck size={14} /> {trusted ? t("findings.untrust") : t("findings.trust")}
            </button>
            {info && d.matches[0] && <ReportFpButton url={fpFormUrl(d.matches[0].rule, d.sha256, info.version)} />}
          </div>
        )}
        <ErrorLine text={err} />
      </div>
    </div>
  );
}

/** Ответы MalwareBazaar и VirusTotal для одного хэша. */
export function ReputationLine({ sha256 }: { sha256: string }) {
  const { t, lang } = useI18n();
  const { reputation } = useStore();
  const r = reputation[sha256];
  if (!r) return null;
  const rows: [string, Verdict | undefined][] = [
    ["MalwareBazaar", r.malwarebazaar],
    ["VirusTotal", r.virustotal],
  ];
  return (
    <div className="stack" style={{ gap: 4, marginBottom: 8 }}>
      {rows
        .filter(([, v]) => v)
        .map(([name, v]) => {
          const { color, text, link } = verdictView(v!, name, t, lang);
          return (
            <div key={name} className="small row" style={{ gap: 6 }}>
              <span className="muted">{name}:</span>
              <span style={{ color }}>{text}</span>
              {link && (
                <LinkButton href={link} title={t("rep.open")}>
                  <ExternalLink size={12} aria-label={t("rep.open")} />
                </LinkButton>
              )}
            </div>
          );
        })}
    </div>
  );
}

export function verdictView(
  v: Verdict,
  service: string,
  t: ReturnType<typeof useI18n>["t"],
  lang: "en" | "ru",
): { color: string; text: string; link: string | null } {
  switch (v.status) {
    case "known":
      return {
        color: "var(--alert)",
        text: [v.label, v.detections, v.first_seen && `${t("rep.firstSeen")} ${formatDay(v.first_seen, lang)}`]
          .filter(Boolean)
          .join(" · "),
        link: v.link,
      };
    case "clean":
      return { color: "var(--clean)", text: t("rep.clean"), link: v.link };
    case "not_found":
      return { color: "var(--muted)", text: t("rep.notFound"), link: null };
    case "error":
      return {
        color: "var(--warn)",
        text:
          v.code === "bad_key"
            ? t("rep.badKey", { service })
            : v.code === "rate_limit"
              ? t("rep.rateLimit", { service })
              : v.message,
        link: null,
      };
  }
}

/** Проверка хэшей найденного онлайн (или подсказка, где взять ключ). */
export function LookupBar({ hashes }: { hashes: string[] }) {
  const { t } = useI18n();
  const nav = useNav();
  const { settings, reputation, lookup, lookupBusy, lookupError } = useStore();
  const done = hashes.every((h) => reputation[h]);
  if (!hasKeys(settings))
    return (
      <div className="muted small">
        {t("rep.noKeys")} <LinkButton onClick={() => nav({ page: "settings", section: "online" })}>{t("rep.noKeysLink")}</LinkButton>
      </div>
    );
  return (
    <div className="row" style={{ gap: 10 }}>
      <button className="btn sm" onClick={() => lookup(hashes)} disabled={lookupBusy}>
        {lookupBusy ? <Loader2 size={14} className="spin" /> : <Globe size={14} />}
        {done ? t("rep.again") : t("rep.check")}
      </button>
      <span className="muted small">{t("rep.privacy")}</span>
      <ErrorLine text={lookupError} />
    </div>
  );
}

/** База сигнатур не скачана или устарела: плашка с обновлением в один клик. */
export function DbStaleBanner() {
  const { t, te, lang } = useI18n();
  const { db, updating, updateLog, updateDb, dbError } = useStore();
  if (!db || (!db.stale && !updating && !dbError)) return null;
  const text = updating
    ? updateLog[updateLog.length - 1] ?? t("db.updating")
    : db.age_days == null
      ? t("db.staleMissing")
      : t("db.staleOld", { n: db.age_days, days: plural(db.age_days, "day", lang) });
  return (
    <div className={`banner ${dbError && !updating ? "error" : ""}`} role="status">
      <DatabaseZap size={18} aria-hidden />
      <span className="grow">{dbError && !updating ? te(dbError) : text}</span>
      <button className="btn sm" onClick={() => updateDb(db.package ?? "core")} disabled={updating}>
        <RefreshCw size={13} className={updating ? "spin" : ""} />
        {updating ? t("db.updating") : t("db.updateNow")}
      </button>
    </div>
  );
}
