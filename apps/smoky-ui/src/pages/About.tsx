import { useState } from "react";
import { openUrl, revealItemInDir } from "@tauri-apps/plugin-opener";
import { ArrowUpCircle, CheckCircle2, ExternalLink, RefreshCw } from "lucide-react";
import logo from "../assets/logo.png";
import { errorText } from "../api";
import { ErrorLine, LinkButton } from "../components";
import { formatDate, useI18n } from "../i18n";
import { useStore } from "../store";

const preview = import.meta.env.MODE === "preview";
const REPO = "https://github.com/digital-bombyx/smoky";

export function About() {
  const { t } = useI18n();
  const { info } = useStore();
  return (
    <>
      <div className="page-head row" style={{ gap: 18 }}>
        <img src={logo} width={72} height={72} alt="" className="about-logo" />
        <div>
          <h1>smoky {info?.version}{preview && "-preview"}</h1>
          <p>{t("about.text")}</p>
        </div>
      </div>
      <div className="card kv">
        {info && (
          <>
            <div className="k">{t("about.dataDir")}</div>
            <div>
              <LinkButton className="mono" onClick={() => revealItemInDir(info.data_dir).catch(() => {})} title={info.data_dir}>
                {info.data_dir}
              </LinkButton>{" "}
              <span className="muted small">({info.portable ? t("about.portable") : t("about.installed")})</span>
            </div>
            <div className="k">{t("about.system")}</div>
            <div>
              {info.os} · {info.computer_name} · {info.user}
            </div>
          </>
        )}
        <div className="k">{t("about.license")}</div>
        <div>GPL-3.0 + NOTICE</div>
        <div className="k">{t("about.source")}</div>
        <div>
          <LinkButton href={REPO}>{preview && "Based on "}smoky by digital-bombyx</LinkButton>
        </div>
        <div className="k">{t("about.thanks")}</div>
        <div className="muted">
          <LinkButton href="https://github.com/VirusTotal/yara-x">YARA-X</LinkButton> ·{" "}
          <LinkButton href="https://github.com/YARAHQ/yara-forge">YARA Forge</LinkButton> ·{" "}
          <LinkButton href="https://www.clamav.net/">ClamAV</LinkButton> ·{" "}
          <LinkButton href="https://github.com/SigmaHQ/sigma">SigmaHQ</LinkButton> ·{" "}
          <LinkButton href="https://github.com/WithSecureLabs/chainsaw">Chainsaw</LinkButton> ·{" "}
          <LinkButton href="https://attack.mitre.org/">MITRE ATT&amp;CK</LinkButton> ·{" "}
          <LinkButton href="https://v2.tauri.app/">Tauri</LinkButton>
        </div>
      </div>
      <Updates />
    </>
  );
}

/** Новая версия smoky: автопроверка раз в сутки, кнопка и ссылка на релиз. */
function Updates() {
  const { t, lang } = useI18n();
  const { appUpdate: st, appUpdateBusy: busy, checkAppUpdate, setAppUpdateAuto, settings } = useStore();
  const [err, setErr] = useState<string | null>(null);
  const auto = settings?.updates.auto_check ?? st?.auto_check ?? true;
  const check = async () => {
    setErr(null);
    try {
      await checkAppUpdate();
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const toggle = async (on: boolean) => {
    setErr(null);
    try {
      await setAppUpdateAuto(on);
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <div className="card stack" style={{ marginTop: 16 }}>
      <h3 className="row">
        <RefreshCw size={16} aria-hidden /> {t("update.title")}
      </h3>
      {st?.newer && st.latest ? (
        <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
          <span className="row" style={{ gap: 6, color: "var(--clean)" }}>
            <ArrowUpCircle size={16} aria-hidden />
            {t("update.newer", { version: st.latest.version, current: st.current })}
          </span>
          <button className="btn primary" onClick={() => openUrl(st.latest!.url).catch(() => {})}>
            <ExternalLink size={14} aria-hidden /> {t("update.open")}
          </button>
        </div>
      ) : (
        st?.latest &&
        !st.error && (
          <div className="row" style={{ gap: 6 }}>
            <CheckCircle2 size={16} style={{ color: "var(--clean)" }} aria-hidden /> {t("update.latest")}
          </div>
        )
      )}
      <div className="muted small">
        {st?.checked ? t("update.checked", { date: formatDate(st.checked, lang) }) : t("update.never")}
      </div>
      {st?.error && <ErrorLine text={t("update.failed", { error: st.error })} />}
      <ErrorLine text={err} />
      <div className="row" style={{ gap: 14, flexWrap: "wrap" }}>
        <button className="btn" onClick={check} disabled={busy}>
          <RefreshCw size={14} className={busy ? "spin" : ""} />
          {busy ? t("update.checking") : t("update.check")}
        </button>
        <label className="check">
          <input type="checkbox" checked={auto} disabled={!settings} onChange={(e) => toggle(e.target.checked)} />
          {t("update.auto")}
        </label>
      </div>
      <div className="muted small">{t("update.hint")}</div>
    </div>
  );
}
