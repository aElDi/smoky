import { revealItemInDir } from "@tauri-apps/plugin-opener";
import logo from "../assets/logo.png";
import { LinkButton } from "../components";
import { useI18n } from "../i18n";
import { useStore } from "../store";

const REPO = "https://github.com/digital-bombyx/smoky";

export function About() {
  const { t } = useI18n();
  const { info } = useStore();
  return (
    <>
      <div className="page-head row" style={{ gap: 18 }}>
        <img src={logo} width={72} height={72} alt="" className="about-logo" />
        <div>
          <h1>smoky {info?.version}</h1>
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
          <LinkButton href={REPO}>smoky by digital-bombyx</LinkButton>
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
    </>
  );
}
