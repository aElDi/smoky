// Состояние приложения: живёт выше страниц, поэтому триаж и проверка
// продолжаются при переходе между вкладками.
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import {
  api,
  detectionsOf,
  errorText,
  hasKeys,
  on,
  type AppInfo,
  type DbInfo,
  type Reputation,
  type ReportEntry,
  type RunResult,
  type ScanProgress,
  type ScanResult,
  type Settings,
  type SettingsPatch,
  type TriageProgress,
  type Trusted,
  type UpdateStatus,
} from "./api";

interface TriageState {
  running: boolean;
  cancelling: boolean;
  progress: TriageProgress | null;
  result: RunResult | null;
  error: string | null;
}

interface ScanState {
  targets: string[];
  running: boolean;
  cancelling: boolean;
  /** Когда началась проверка (мс) — для таймера. */
  startedAt: number | null;
  progress: ScanProgress | null;
  /** Сколько файлов собирались проверить (последний прогресс YARA). */
  total: number | null;
  result: ScanResult | null;
  error: string | null;
  quarantine: boolean;
}

interface Store {
  info: AppInfo | null;
  db: DbInfo | null;
  dbError: string | null;
  updating: boolean;
  updateLog: string[];
  updateDb: (pkg: string) => Promise<void>;
  /** `null` — ещё загружаются. */
  reports: ReportEntry[] | null;
  refreshReports: () => void;
  quarantineCount: number;
  refreshQuarantine: () => void;

  triage: TriageState;
  runTriage: (noBaseline: boolean) => Promise<void>;
  cancelTriage: () => void;

  scan: ScanState;
  setTargets: (t: string[]) => void;
  addTargets: (t: string[]) => void;
  setScanQuarantine: (q: boolean) => void;
  runScan: () => Promise<void>;
  cancelScan: () => void;
  /** Пути из проводника: добавить и запустить проверку. */
  openPaths: (paths: string[]) => void;

  settings: Settings | null;
  saveSettings: (patch: SettingsPatch) => Promise<void>;
  /** Доверять (или перестать) находке или файлу. */
  setTrusted: (item: Trusted | Trusted[], on: boolean) => Promise<void>;
  /** Репутация хэшей найденного: sha256 → ответ сервисов. */
  reputation: Record<string, Reputation>;
  lookupBusy: boolean;
  lookupError: string | null;
  lookup: (hashes: string[]) => Promise<void>;

  /** Новая версия smoky: итог последней проверки. */
  appUpdate: UpdateStatus | null;
  appUpdateBusy: boolean;
  /** Проверить сейчас (кнопка «Проверить обновления»). */
  checkAppUpdate: () => Promise<void>;
  setAppUpdateAuto: (on: boolean) => Promise<void>;
}

/** Как часто окно спрашивает бэкенд, не пора ли проверить (сам он проверяет раз в сутки). */
const UPDATE_POLL_MS = 60 * 60 * 1000;

const Ctx = createContext<Store | null>(null);

export function StoreProvider({ children }: { children: ReactNode }) {
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [db, setDb] = useState<DbInfo | null>(null);
  const [dbError, setDbError] = useState<string | null>(null);
  const [updating, setUpdating] = useState(false);
  const [updateLog, setUpdateLog] = useState<string[]>([]);
  const [reports, setReports] = useState<ReportEntry[] | null>(null);
  const [quarantineCount, setQuarantineCount] = useState(0);
  const [triage, setTriage] = useState<TriageState>({
    running: false,
    cancelling: false,
    progress: null,
    result: null,
    error: null,
  });
  const [scan, setScan] = useState<ScanState>({
    targets: [],
    running: false,
    cancelling: false,
    startedAt: null,
    progress: null,
    total: null,
    result: null,
    error: null,
    quarantine: false,
  });
  const [settings, setSettings] = useState<Settings | null>(null);
  const [reputation, setReputation] = useState<Record<string, Reputation>>({});
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [appUpdate, setAppUpdate] = useState<UpdateStatus | null>(null);
  const [appUpdateBusy, setAppUpdateBusy] = useState(false);
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const scanRef = useRef(scan);
  scanRef.current = scan;
  const runScanRef = useRef<() => Promise<void>>(async () => {});

  const refreshReports = useCallback(() => {
    api.reportsList().then(setReports).catch(() => {});
  }, []);
  const refreshQuarantine = useCallback(() => {
    api
      .quarantineList()
      .then((l) => setQuarantineCount(l.length))
      .catch(() => {});
  }, []);

  useEffect(() => {
    api.appInfo().then(setInfo).catch(() => {});
    api.settingsGet().then(setSettings).catch(() => {});
    api
      .dbInfo()
      .then(setDb)
      .catch((e) => setDbError(errorText(e)));
    refreshReports();
    refreshQuarantine();

    // Новая версия: сначала сохранённый итог, затем проверка, если подошёл
    // срок (раз в сутки, если не отключено); окно может быть открыто днями
    api.updateStatus().then(setAppUpdate).catch(() => {});
    const autoCheck = () =>
      api
        .updateCheck(false)
        .then(setAppUpdate)
        .catch(() => {});
    autoCheck();
    const poll = window.setInterval(autoCheck, UPDATE_POLL_MS);

    const unl = [
      on.triageProgress((p) => setTriage((s) => ({ ...s, progress: p }))),
      on.scanProgress((p) =>
        setScan((s) => ({ ...s, progress: p, total: p.engine === "YARA" ? p.total : s.total ?? p.total })),
      ),
      on.updateLog((line) => setUpdateLog((l) => [...l, line])),
    ];
    return () => {
      window.clearInterval(poll);
      unl.forEach((p) => p.then((f) => f()));
    };
  }, [refreshReports, refreshQuarantine]);

  const updateDb = async (pkg: string) => {
    setUpdating(true);
    setUpdateLog([]);
    setDbError(null);
    try {
      setDb(await api.updateRules(pkg));
    } catch (e) {
      setDbError(errorText(e));
    } finally {
      setUpdating(false);
    }
  };

  const triageRef = useRef(triage);
  triageRef.current = triage;
  const runTriage = async (noBaseline: boolean) => {
    if (triageRef.current.running) return;
    setTriage({ running: true, cancelling: false, progress: null, result: null, error: null });
    try {
      const result = await api.runTriage(noBaseline);
      setTriage({ running: false, cancelling: false, progress: null, result, error: null });
    } catch (e) {
      const err = errorText(e);
      // Отмену пользователь сделал сам — это не ошибка
      setTriage({
        running: false,
        cancelling: false,
        progress: null,
        result: null,
        error: err === "@triage_cancelled" ? null : err,
      });
    }
    refreshReports();
  };
  const cancelTriage = () => {
    setTriage((s) => ({ ...s, cancelling: true }));
    api.cancelTriage().catch(() => {});
  };

  const lookup = useCallback(async (hashes: string[]) => {
    if (!hashes.length) return;
    setLookupBusy(true);
    setLookupError(null);
    try {
      const res = await api.lookupHashes(hashes);
      setReputation((r) => ({ ...r, ...Object.fromEntries(res.map((x) => [x.sha256, x])) }));
    } catch (e) {
      setLookupError(errorText(e));
    } finally {
      setLookupBusy(false);
    }
  }, []);

  const saveSettings = async (patch: SettingsPatch) => {
    setSettings(await api.settingsSet(patch));
  };

  const checkAppUpdate = async () => {
    setAppUpdateBusy(true);
    try {
      setAppUpdate(await api.updateCheck(true));
    } finally {
      setAppUpdateBusy(false);
    }
  };
  const setAppUpdateAuto = async (on: boolean) => {
    await saveSettings({ update_auto_check: on });
    // Включили — проверить сразу, если сутки уже прошли
    setAppUpdate(await (on ? api.updateCheck(false) : api.updateStatus()));
  };
  const setTrusted = async (item: Trusted | Trusted[], on: boolean) => {
    const items = Array.isArray(item) ? item : [item];
    const keys = new Set(items.map((i) => i.key));
    const cur = settingsRef.current?.trusted ?? [];
    const rest = cur.filter((t) => !keys.has(t.key));
    await saveSettings({ trusted: on ? [...rest, ...items] : rest });
  };

  const runScan = async () => {
    const { targets, quarantine } = scanRef.current;
    setScan((s) => ({
      ...s,
      running: true,
      cancelling: false,
      startedAt: Date.now(),
      progress: null,
      total: null,
      result: null,
      error: null,
    }));
    try {
      const result = await api.scanPaths(targets, quarantine);
      setScan((s) => ({ ...s, running: false, cancelling: false, result }));
      // Хэши найденного — в MalwareBazaar/VirusTotal, если пользователь так настроил
      const st = settingsRef.current;
      if (st?.auto_lookup && hasKeys(st)) {
        const hashes = detectionsOf(result.report).map((d) => d.sha256);
        lookup(hashes);
      }
    } catch (e) {
      setScan((s) => ({ ...s, running: false, cancelling: false, error: errorText(e) }));
    }
    refreshReports();
    refreshQuarantine();
  };
  runScanRef.current = runScan;

  // Выделение нескольких файлов в проводнике приходит по одному пути на
  // запуск: собираем пути, пока они идут, и проверяем всё разом
  const openTimer = useRef<number | null>(null);
  const openPaths = useCallback((paths: string[]) => {
    const s = scanRef.current;
    const fresh = openTimer.current === null && !s.running;
    setScan((st) => ({
      ...st,
      targets: Array.from(new Set([...(fresh ? [] : st.targets), ...paths])),
      ...(fresh ? { result: null, error: null } : {}),
    }));
    if (s.running) return;
    if (openTimer.current !== null) window.clearTimeout(openTimer.current);
    openTimer.current = window.setTimeout(() => {
      openTimer.current = null;
      if (!scanRef.current.running) runScanRef.current();
    }, 700);
  }, []);

  const addTargets = useCallback(
    (t: string[]) => setScan((s) => (s.running ? s : { ...s, targets: Array.from(new Set([...s.targets, ...t])) })),
    [],
  );

  return (
    <Ctx.Provider
      value={{
        info,
        db,
        dbError,
        updating,
        updateLog,
        updateDb,
        reports,
        refreshReports,
        quarantineCount,
        refreshQuarantine,
        triage,
        runTriage,
        cancelTriage,
        scan,
        setTargets: (t) => setScan((s) => ({ ...s, targets: t })),
        addTargets,
        setScanQuarantine: (q) => setScan((s) => ({ ...s, quarantine: q })),
        runScan,
        cancelScan: () => {
          setScan((s) => ({ ...s, cancelling: true }));
          api.cancelScan().catch(() => {});
        },
        openPaths,
        settings,
        saveSettings,
        setTrusted,
        reputation,
        lookupBusy,
        lookupError,
        lookup,
        appUpdate,
        appUpdateBusy,
        checkAppUpdate,
        setAppUpdateAuto,
      }}
    >
      {children}
    </Ctx.Provider>
  );
}

export function useStore(): Store {
  const c = useContext(Ctx);
  if (!c) throw new Error("StoreProvider missing");
  return c;
}
