//! Пути Windows для проверок «откуда запущено»: нормализация без обращения
//! к диску (`..`, `\\?\`, `/`, кавычки, регистр) и точные списки доверенных
//! каталогов. Подстрочные проверки (`contains("c:\windows\system32")`) и
//! префикс `%SystemRoot%\` пропускали `C:\Windows\Temp`,
//! `System32\spool\drivers\color` и `System32\..\..\Users\x`.

/// Нормализованный путь: нижний регистр, `\` как разделитель, без кавычек,
/// без `\\?\` и `\??\`, с разрешёнными `.` и `..`.
pub fn normalize(path: &str) -> String {
    let p = path.trim().trim_matches('"').replace('/', "\\");
    let p = p
        .strip_prefix(r"\\?\")
        .or_else(|| p.strip_prefix(r"\??\"))
        .unwrap_or(&p)
        .to_lowercase();
    let unc = p.starts_with(r"\\");
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                // Корень диска (`c:`) не поднимается выше себя
                if parts.len() > 1 || parts.first().is_some_and(|f| !f.ends_with(':')) {
                    parts.pop();
                }
            }
            _ => parts.push(part),
        }
    }
    let joined = parts.join("\\");
    if unc {
        format!(r"\\{joined}")
    } else {
        joined
    }
}

/// Каталог нормализованного пути (без завершающего `\`).
fn parent(norm: &str) -> &str {
    norm.rsplit_once('\\').map(|(d, _)| d).unwrap_or("")
}

/// Путь лежит внутри каталога `dir` (на любой глубине).
pub fn is_under(path: &str, dir: &str) -> bool {
    let dir = normalize(dir);
    !dir.is_empty() && normalize(path).starts_with(&format!("{dir}\\"))
}

/// Исполняемый файл из командной строки: в кавычках — до кавычки; без
/// кавычек — до `.exe` включительно (неэкранированные пути с пробелами,
/// как `C:\Program Files\x\y.exe -k`), иначе первый токен.
pub fn exe_of_cmdline(cmd: &str) -> String {
    let cmd = cmd.trim();
    if let Some(rest) = cmd.strip_prefix('"') {
        return rest.split('"').next().unwrap_or_default().to_string();
    }
    let lower = cmd.to_ascii_lowercase();
    if let Some(pos) = lower.find(".exe") {
        let end = pos + 4;
        if lower[end..].is_empty() || lower[end..].starts_with(char::is_whitespace) {
            return cmd[..end].to_string();
        }
    }
    cmd.split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Бинарник лежит прямо в защищённом системном каталоге: `%SystemRoot%`,
/// `System32`, `SysWOW64` (без подкаталогов — среди них есть доступные
/// пользователю на запись) или в пакете `%SystemRoot%\SystemApps\<пакет>`.
pub fn is_trusted_system_binary(path: &str, system_root: &str) -> bool {
    let sr = normalize(system_root);
    if sr.is_empty() {
        return false;
    }
    let dir = parent_owned(path);
    dir == sr
        || dir == format!(r"{sr}\system32")
        || dir == format!(r"{sr}\syswow64")
        || parent(&dir) == format!(r"{sr}\systemapps")
}

fn parent_owned(path: &str) -> String {
    parent(&normalize(path)).to_string()
}

/// Путь внутри System32/SysWOW64 (на любой глубине), кроме известных
/// подкаталогов, доступных пользователю на запись.
pub fn is_in_system_dirs(path: &str, system_root: &str) -> bool {
    let p = normalize(path);
    let sr = normalize(system_root);
    if sr.is_empty() {
        return false;
    }
    let under = |dir: String| p.starts_with(&format!("{dir}\\"));
    (under(format!(r"{sr}\system32")) || under(format!(r"{sr}\syswow64")))
        && !WRITABLE.iter().any(|w| p.contains(w))
}

const WRITABLE: &[&str] = &[
    r"\system32\spool\drivers\color\",
    r"\system32\tasks\",
    r"\system32\com\dmp\",
    r"\system32\microsoft\crypto\rsa\machinekeys\",
    r"\system32\fxstmp\",
    r"\syswow64\tasks\",
    r"\syswow64\com\dmp\",
];

/// Каталоги, куда обычный пользователь писать не может: System32/SysWOW64
/// (на любой глубине, кроме известных записываемых), .NET Framework,
/// Program Files и платформа Defender. Для служб: бинарник вне этих мест — подозрителен
/// независимо от учётной записи.
pub fn is_protected_install_dir(path: &str, system_root: &str, program_files: &str) -> bool {
    let p = normalize(path);
    let pf = normalize(program_files);
    let under = |dir: &str| !dir.is_empty() && p.starts_with(&format!("{dir}\\"));
    let in_system = is_in_system_dirs(path, system_root);
    // .NET Framework (службы WPF FontCache, NetTcpPortSharing). Кроме
    // «Temporary ASP.NET Files»: туда пишут веб-приложения
    let sr = normalize(system_root);
    let in_dotnet = ["framework", "framework64"]
        .iter()
        .any(|f| under(&format!(r"{sr}\microsoft.net\{f}")))
        && !p.contains(r"\temporary asp.net files\");
    // Обслуживание Windows (служба TrustedInstaller): папкой владеет
    // TrustedInstaller, администратор писать в неё не может
    let in_servicing = under(&format!(r"{sr}\servicing"));
    in_system
        || in_dotnet
        || in_servicing
        || under(&pf)
        || under(&format!("{pf} (x86)"))
        || p.contains(r"\programdata\microsoft\windows defender\platform\")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SR: &str = r"C:\Windows";

    #[test]
    fn normalizes_dots_and_prefixes() {
        assert_eq!(
            normalize(r#""\\?\C:\Windows\System32\..\..\Users\x\evil.exe""#),
            r"c:\users\x\evil.exe"
        );
        assert_eq!(normalize(r"C:/a/./b/../c"), r"c:\a\c");
        assert_eq!(normalize(r"C:\..\..\x"), r"c:\x");
    }

    #[test]
    fn trusted_system_binary_is_exact() {
        assert!(is_trusted_system_binary(
            r"C:\Windows\System32\svchost.exe",
            SR
        ));
        assert!(is_trusted_system_binary(r"C:\Windows\explorer.exe", SR));
        assert!(is_trusted_system_binary(
            r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe",
            SR
        ));
        assert!(!is_trusted_system_binary(
            r"C:\Windows\Temp\svchost.exe",
            SR
        ));
        assert!(!is_trusted_system_binary(
            r"C:\Windows\System32\spool\drivers\color\svchost.exe",
            SR
        ));
        assert!(!is_trusted_system_binary(
            r"C:\Windows\System32\..\..\Users\Public\svchost.exe",
            SR
        ));
    }

    #[test]
    fn protected_dirs_for_services() {
        let pf = r"C:\Program Files";
        assert!(is_protected_install_dir(
            r"C:\Windows\System32\svchost.exe",
            SR,
            pf
        ));
        assert!(is_protected_install_dir(
            r"C:\Program Files (x86)\G\u.exe",
            SR,
            pf
        ));
        assert!(!is_protected_install_dir(
            r"C:\Users\Public\evil.exe",
            SR,
            pf
        ));
        assert!(!is_protected_install_dir(
            r"C:\Windows\Temp\evil.exe",
            SR,
            pf
        ));
        assert!(!is_protected_install_dir(
            r"C:\Windows\System32\spool\drivers\color\evil.exe",
            SR,
            pf
        ));
        assert!(is_protected_install_dir(
            r"C:\WINDOWS\Microsoft.NET\Framework64\v4.0.30319\SMSvcHost.exe",
            SR,
            pf
        ));
        assert!(is_protected_install_dir(
            r"C:\Windows\Microsoft.Net\Framework64\v3.0\WPF\PresentationFontCache.exe",
            SR,
            pf
        ));
        assert!(!is_protected_install_dir(
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\x\evil.exe",
            SR,
            pf
        ));
        assert!(is_protected_install_dir(
            r"C:\WINDOWS\servicing\TrustedInstaller.exe",
            SR,
            pf
        ));
        assert!(!is_protected_install_dir(
            r"C:\Windows\servicingx\evil.exe",
            SR,
            pf
        ));
        assert!(!is_protected_install_dir(
            r"C:\Windows\Microsoft.NET\evil.exe",
            SR,
            pf
        ));
    }

    #[test]
    fn exe_from_cmdline() {
        assert_eq!(
            exe_of_cmdline(r"C:\Program Files\A B\svc.exe -k x"),
            r"C:\Program Files\A B\svc.exe"
        );
        assert_eq!(exe_of_cmdline(r#""C:\a b\c.exe" -x"#), r"C:\a b\c.exe");
        assert_eq!(exe_of_cmdline(r"rundll32 evil.dll"), "rundll32");
    }
}
