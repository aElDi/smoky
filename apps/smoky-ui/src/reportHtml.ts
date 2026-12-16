// Отчёт одним HTML-файлом, чтобы переслать: без скриптов и внешних
// ресурсов, со строгим CSP. Все строки из отчёта — данные с проверяемой
// машины (их мог написать вредонос), поэтому экранируются, а скрытые
// символы (RLO и прочие) показываются как [U+XXXX].
import { counts, nothingFoundLast, type Finding, type Settings, splitTrusted, type Report, type ReportKind, type Severity } from "./api";
import { findingText, problemsText } from "./components";
import { formatDate, reportKindKey, type I18n } from "./i18n";

type Tr = Pick<I18n, "t" | "tCat" | "explain" | "tMitre" | "num" | "lang">;

const HIDDEN =
  /[؜​-‏‪-‮⁠-⁤⁦-⁩﻿\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]|[\u{E0000}-\u{E007F}]/gu;

/** Скрытые символы — видимыми, как в ответах MCP. */
export function defang(s: string): string {
  return s.replace(HIDDEN, (c) => `[U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}]`);
}

/** Экранирование для текста и значений атрибутов в кавычках. */
export function esc(s: string): string {
  return defang(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

function mitreLink(id: string, tr: Tr): string {
  const name = tr.tMitre(id);
  const label = esc(name ? `${id} · ${name}` : id);
  const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(id);
  if (!m) return `<span class="tag">${label}</span>`;
  const url = `https://attack.mitre.org/techniques/T${m[1]}/${m[2] ? m[2] + "/" : ""}`;
  return `<a class="tag" href="${url}" rel="noreferrer noopener">${label}</a>`;
}

function hasData(f: Finding): boolean {
  return f.data != null && !(Array.isArray(f.data) && f.data.length === 0);
}

function findingHtml(f: Finding, tr: Tr): string {
  const { t } = tr;
  const ex = tr.explain(f.category);
  const parts = [
    `<article class="finding ${f.severity}">`,
    `<header><span class="pill ${f.severity}">${esc(t(`sev.${f.severity}`))}</span>`,
    `<span class="cat">${esc(tr.tCat(f.category))}</span></header>`,
    `<p class="msg">${esc(findingText(f, tr))}</p>`,
  ];
  if (f.severity !== "INFO" && (ex.what || ex.todo)) {
    parts.push("<dl>");
    if (ex.what) parts.push(`<dt>${esc(t("findings.what"))}</dt><dd>${esc(ex.what)}</dd>`);
    if (ex.todo) parts.push(`<dt>${esc(t("findings.todo"))}</dt><dd>${esc(ex.todo)}</dd>`);
    parts.push("</dl>");
  }
  if (f.mitre && f.mitre.length > 0) {
    parts.push(`<p class="mitre">${f.mitre.map((m) => mitreLink(m, tr)).join(" ")}</p>`);
  }
  if (hasData(f)) {
    parts.push(
      `<details><summary>${esc(t("findings.tech"))}</summary><pre>${esc(JSON.stringify(f.data, null, 2))}</pre></details>`,
    );
  }
  parts.push("</article>");
  return parts.join("");
}

function section(sev: Severity, list: Finding[], tr: Tr, open: boolean): string {
  if (list.length === 0) return "";
  const head = `${esc(tr.t(`html.${sev}`))} <span class="n">${esc(tr.num(list.length))}</span>`;
  const body = list.map((f) => findingHtml(f, tr)).join("\n");
  // Сведения свёрнуты: их много, а читателю нужны прежде всего проблемы
  return open
    ? `<section><h2 class="${sev}">${head}</h2>\n${body}</section>`
    : `<section><details><summary><h2 class="${sev}">${head}</h2></summary>\n${body}</details></section>`;
}

/** Отчёт целиком: готовый HTML-документ. */
export function reportHtml(
  report: Report,
  kind: ReportKind,
  tr: Tr,
  settings: Settings | null,
): string {
  const { t, lang } = tr;
  // Групповые находки делятся по элементам: доверенные — в свой раздел
  const { shown, trusted } = splitTrusted(report.findings, settings);
  const c = counts(shown);
  const kindTitle = t(reportKindKey(kind));
  const verdict = c.ALERT || c.WARN ? problemsText(c, lang) : t("reports.clean");
  const date = formatDate(report.started, lang);
  const s = report.system;

  const meta: [string, string][] = [[t("html.date"), date]];
  // Вне домена Windows отдаёт имя компьютера или WORKGROUP — не повторяем
  const domain = s.domain && ![s.computer_name.toLowerCase(), "workgroup"].includes(s.domain.toLowerCase()) ? s.domain : "";
  if (s.computer_name) meta.push([t("html.computer"), domain ? `${s.computer_name} (${domain})` : s.computer_name]);
  if (s.os) meta.push([t("html.windows"), s.os]);
  if (s.current_user) meta.push([t("html.user"), s.current_user]);
  if (kind === "triage") meta.push([t("html.admin"), s.is_admin ? t("html.yes") : t("html.no")]);
  if (report.targets && report.targets.length > 0) meta.push([t("html.targets"), report.targets.join("\n")]);

  const bySev = (sev: Severity) => nothingFoundLast(shown.filter((f) => f.severity === sev));
  const body = [
    section("ALERT", bySev("ALERT"), tr, true),
    section("WARN", bySev("WARN"), tr, true),
    c.ALERT || c.WARN ? "" : `<p class="clean">${esc(t("html.clean"))}</p>`,
    section("INFO", bySev("INFO"), tr, false),
    trusted.length > 0
      ? `<section><details><summary><h2 class="INFO">${esc(t("html.trusted"))} <span class="n">${esc(tr.num(trusted.length))}</span></h2></summary>\n${trusted.map((f) => findingHtml(f, tr)).join("\n")}</details></section>`
      : "",
  ].join("\n");

  const title = `${t("html.title")} · ${kindTitle} · ${date}`;
  return `<!DOCTYPE html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="smoky ${esc(report.smoky_version)}">
<title>${esc(title)}</title>
<style>${CSS}</style>
</head>
<body>
<main>
<p class="brand">smoky</p>
<h1>${esc(kindTitle)} · ${esc(verdict)}</h1>
<p class="counts"><span class="pill ALERT">${esc(t("sev.ALERT"))} ${esc(tr.num(c.ALERT))}</span> <span class="pill WARN">${esc(t("sev.WARN"))} ${esc(tr.num(c.WARN))}</span> <span class="pill INFO">${esc(t("sev.INFO"))} ${esc(tr.num(c.INFO))}</span></p>
<dl class="meta">${meta.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
<p class="note">${esc(t("html.intro"))}</p>
${body}
<footer><p>${esc(t("html.privacy"))}</p><p>${esc(t("html.made", { v: report.smoky_version }))} · <a href="https://github.com/digital-bombyx/smoky" rel="noreferrer noopener">github.com/digital-bombyx/smoky</a></p></footer>
</main>
</body>
</html>
`;
}

const CSS = `
:root{color-scheme:light dark;--bg:#faf7f8;--card:#fff;--fg:#1d1418;--muted:#6b5a61;--line:#e6dbe0;--accent:#b0213f;
--alert:#c0262d;--alert-bg:#fde8e8;--warn:#9a5b00;--warn-bg:#fff1d6;--info:#46607a;--info-bg:#e8eef4}
@media (prefers-color-scheme:dark){:root{--bg:#140b10;--card:#1e1218;--fg:#f1e7eb;--muted:#a8949c;--line:#3a2430;--accent:#e0496a;
--alert:#ff7b7b;--alert-bg:#3d1518;--warn:#ffc266;--warn-bg:#3a2a0e;--info:#9fb7cf;--info-bg:#1b2632}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif}
main{max-width:920px;margin:0 auto;padding:32px 20px 48px}
.brand{margin:0;font-weight:800;letter-spacing:.04em;color:var(--accent);font-size:20px}
h1{font-size:26px;margin:4px 0 12px;line-height:1.25}
h2{font-size:18px;margin:0;display:inline}
section{margin-top:28px}
section>h2{display:block;margin-bottom:12px}
h2.ALERT{color:var(--alert)}h2.WARN{color:var(--warn)}h2.INFO{color:var(--info)}
.n{color:var(--muted);font-weight:400}
summary{cursor:pointer;margin-bottom:12px}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.02em}
.pill.ALERT{background:var(--alert-bg);color:var(--alert)}.pill.WARN{background:var(--warn-bg);color:var(--warn)}.pill.INFO{background:var(--info-bg);color:var(--info)}
.counts{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 16px}
.meta{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0 0 16px;padding:14px 16px;background:var(--card);border:1px solid var(--line);border-radius:10px}
.meta dt{color:var(--muted)}.meta dd{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}
.note{color:var(--muted);margin:0}
.clean{margin-top:24px;font-size:17px}
.finding{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--info);border-radius:10px;padding:12px 16px;margin-bottom:10px;break-inside:avoid}
.finding.ALERT{border-left-color:var(--alert)}.finding.WARN{border-left-color:var(--warn)}
.finding header{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.cat{color:var(--muted);font-size:13px}
.msg{margin:6px 0 0;font-weight:600;overflow-wrap:anywhere}
.finding dl{margin:10px 0 0}.finding dt{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin-top:6px}.finding dd{margin:2px 0 0}
.mitre{margin:10px 0 0;display:flex;gap:6px;flex-wrap:wrap}
.tag{font-size:12px;padding:2px 8px;border:1px solid var(--line);border-radius:6px;color:var(--fg);text-decoration:none}
a.tag:hover{border-color:var(--accent)}
.finding details{margin-top:10px}.finding summary{font-size:13px;color:var(--muted);margin:0}
pre{margin:8px 0 0;padding:10px 12px;background:var(--bg);border:1px solid var(--line);border-radius:8px;font:12px/1.45 Consolas,"Cascadia Mono",monospace;white-space:pre-wrap;overflow-wrap:anywhere;max-height:480px;overflow:auto}
footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}
footer a{color:var(--accent)}
@media print{body{background:#fff;color:#000}main{max-width:none;padding:0}pre{max-height:none}}
`;
