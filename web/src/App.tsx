/// <reference types="vite/client" />
import { useEffect, useRef, useState, type FormEvent } from "react";

import Markdown from "react-markdown";

type Severity = "critical" | "high" | "medium" | "low" | "info";
type Finding = {
  rule?: string;
  file: string;
  line_start: number;
  line_end: number;
  evidence_snippet: string;
  severity: Severity;
  explanation: string;
  category: string;
  big_o_time?: string | null;
  big_o_space?: string | null;
  what?: string | null;
  where?: string | null;
  how?: string | null;
  confidence?: string | null;
  assumptions?: string | null;
};
type Telemetry = {
  latency_ms: number;
  ttft_ms?: number | null;
  llm_calls: number;
  tokens_in?: number | null;
  tokens_out?: number | null;
  cache_hit: boolean;
  scanners_ran: string[];
  scanners_skipped: string[];
};
type RepositoryScan = {
  repo_id: string;
  commit_sha: string;
  file_count: number;
  languages: string[];
  overview?: string;
  static_findings: Finding[];
  scanners_ran: string[];
  scanners_skipped: string[];
  cache_hit: boolean;
};
type Ingest = RepositoryScan & { telemetry: Telemetry };
type ReviewResult = {
  mode: string;
  answer: string;
  findings: Finding[];
  session_id?: string | null;
  telemetry: Telemetry;
  answer_source?: "readme" | "code";
};
type Mode = "auto" | "summary" | "bugs" | "security" | "complexity" | "qa" | "full_review";
type Depth = "quick" | "in_depth";
type FindingsView = "summary" | "detailed";
type ChatEntry = {
  role: "user" | "assistant";
  content: string;
  findings?: Finding[];
  source?: "readme" | "code";
  question?: string;
};
type ConnectionSettings = {
  apiBase: string;
  apiKey: string;
  provider: string;
  providerKey: string;
};
type FindingFilter = "all" | "bugs" | "security";
type SeverityFilter = "all" | Severity;
type Session = {
  id: string;
  repo_id: string;
  title: string;
  created_at: number;
  updated_at: number;
  message_count: number;
};

const progress: Record<string, string> = {
  accepted: "Review accepted", routing: "Selecting review mode", static_scan: "Checking source files",
  quick_readme: "Checking README", analysis_analysis: "Reviewing code",
  complexity_analysis: "Estimating complexity",
};

const modes: { id: Mode; label: string }[] = [
  { id: "auto", label: "Auto" },
  { id: "summary", label: "Overview" },
  { id: "bugs", label: "Bugs" },
  { id: "security", label: "Security" },
  { id: "full_review", label: "Full report" },
];
const PAGE_SIZE = 10;
const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];
const findingFilters: { id: FindingFilter; label: string }[] = [
  { id: "all", label: "All" },
  { id: "bugs", label: "Bugs" },
  { id: "security", label: "Security" },

];
const severityFilters: { id: SeverityFilter; label: string }[] = [
  { id: "all", label: "Any severity" },
  { id: "critical", label: "Critical" },
  { id: "high", label: "High" },
  { id: "medium", label: "Medium" },
  { id: "low", label: "Low" },
  { id: "info", label: "Info" },
];
const localUI = import.meta.env.DEV && import.meta.env.VITE_LOCAL_UI === "1"
  && window.location.origin === "http://localhost:3001";
const localOrigin = "http://127.0.0.1:8001";
const connectionStorageKey = localUI ? "code-review-team.local.v1" : "code-review-team.connection.v2";

function readConnectionSettings(): ConnectionSettings & { saved: boolean } {
  const defaults = {
    apiBase: localUI ? localOrigin : import.meta.env.DEV ? "http://127.0.0.1:8000" : window.location.origin,
    apiKey: "",
    provider: "",
    providerKey: "",
    saved: false,
  };
  try {
    window.sessionStorage.removeItem("code-review-team.connection.v1");
    const raw = window.sessionStorage.getItem(connectionStorageKey);
    if (!raw) return defaults;
    const saved = JSON.parse(raw) as Partial<ConnectionSettings>;
    return {
      apiBase: typeof saved.apiBase === "string" ? saved.apiBase : defaults.apiBase,
      apiKey: typeof saved.apiKey === "string" ? saved.apiKey : "",
      provider: ["gemini", "groq", "openrouter"].includes(saved.provider ?? "")
        ? saved.provider!
        : "",
      providerKey: typeof saved.providerKey === "string" ? saved.providerKey : "",
      saved: true,
    };
  } catch {
    return defaults;
  }
}

function apiFetch(url: string, options: RequestInit) {
  return fetch(url, { ...options, credentials: "include", redirect: "error" });
}

async function readApiPayload(response: Response): Promise<unknown> {
  const text = await response.text();
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    if (response.headers.get("content-type")?.includes("text/html") || text.trimStart().startsWith("<")) {
      throw new Error(
        "This address returned the web page. Set API address to the backend, usually http://127.0.0.1:8000.",
      );
    }
    throw new Error("The backend returned an unreadable response. Check its logs.");
  }
}

function testFile(path: string) {
  return /(^|\/)(tests?|__tests__|fixtures?|__fixtures__)\/|(^|\/)test_|_test\.py$|\.(test|spec)\./i.test(path.replaceAll("\\", "/"));
}

function matchesFindingFilter(finding: Finding, filter: FindingFilter): boolean {
  if (filter === "all") return ["bug", "security", "secret"].includes(finding.category);
  if (filter === "bugs") return finding.category === "bug";
  return finding.category === "security" || finding.category === "secret";
}

function getErrorMessage(payload: unknown): string {
  if (typeof payload === "object" && payload !== null && "detail" in payload) {
    const data = payload as { detail: unknown; status_code?: unknown; provider?: unknown };
    let detail = data.detail;
    if (typeof detail === "string") {
      try {
        detail = JSON.parse(detail) as unknown;
      } catch {
        // Keep ordinary backend messages as-is.
      }
    }
    if (typeof detail === "object" && detail !== null) {
      const nested = detail as { detail?: unknown; message?: unknown };
      detail = nested.detail ?? nested.message ?? detail;
    }
    if (detail === "Invalid API key") {
      return "This backend does not recognize the saved service key. Create a fresh key in this checkout, then replace the Service API key here and save.";
    }
    if (typeof detail === "string" && detail.includes("No LLM provider key is configured")) {
      return "Repository scanning works, but no AI provider key reached the backend. Select your provider, enter its key in the provider key field, then save settings.";
    }
    const statusCode = typeof data.status_code === "number" ? data.status_code : undefined;
    if (statusCode !== undefined) {
      const provider = typeof data.provider === "string" ? `${data.provider} provider` : "Provider";
      if ([400, 401, 403].includes(statusCode)) {
        return `${provider} rejected the credentials or request (${statusCode}). Check the key and request settings.`;
      }
      if (statusCode === 404) return `${provider} could not find the configured model (404). Check the model name.`;
      if (statusCode === 429) return `${provider} rate limit reached (429). Wait briefly, then retry.`;
      if (statusCode >= 500) return `${provider} is temporarily unavailable (${statusCode}). Try again shortly.`;
    }
    if (detail === "Provider request failed") {
      return "The provider request failed. Check the provider key and model settings, then try again.";
    }
    return typeof detail === "string" ? detail : JSON.stringify(detail);
  }
  return "The request failed. Check the API address and credentials.";
}

function languageSummary(languages: string[]): string {
  const counts = new Map<string, number>();
  for (const language of languages) counts.set(language, (counts.get(language) ?? 0) + 1);
  return [...counts]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([language, count]) => `${language} (${count})`)
    .join(" · ") || "Not detected";
}

function requestErrorMessage(error: unknown, fallback: string, apiBase: string): string {
  if (error instanceof TypeError) {
    let address = "the configured API address";
    try {
      address = new URL(apiBase).origin;
    } catch {
      // Keep a useful setup message when the address itself is malformed.
    }
    return `Could not reach ${address}. Start the backend and check the API address and CORS settings.`;
  }
  if (error instanceof SyntaxError) {
    return "The API returned an unreadable response. Check the API address and backend logs.";
  }
  return error instanceof Error ? error.message : fallback;
}

function severityRank(severity: Severity): number {
  return { critical: 0, high: 1, medium: 2, low: 3, info: 4 }[severity];
}

function repositoryLabel(url: string, upload: File | null): string {
  if (upload) return upload.name;
  try {
    const segments = new URL(url).pathname.split("/").filter(Boolean);
    if (segments.length >= 2) return segments.slice(-2).join("/").replace(/\.git$/i, "");
  } catch {
    // Ingestion owns URL validation and will show its API error to the user.
  }
  return url || "Repository";
}

export default function App() {
  const [apiBase, setApiBase] = useState(() => readConnectionSettings().apiBase);
  const [apiKey, setApiKey] = useState(() => readConnectionSettings().apiKey);
  const [provider, setProvider] = useState(() => readConnectionSettings().provider);
  const [providerKey, setProviderKey] = useState(() => readConnectionSettings().providerKey);
  const [repoUrl, setRepoUrl] = useState("");
  const [repoLabel, setRepoLabel] = useState("");
  const [repo, setRepo] = useState<RepositoryScan | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<Mode>("auto");
  const [depth, setDepth] = useState<Depth>("quick");
  const [dark, setDark] = useState(false);
  const [messages, setMessages] = useState<ChatEntry[]>([]);
  const [answer, setAnswer] = useState("");
  const [showTests, setShowTests] = useState(false);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scanAvailable, setScanAvailable] = useState(false);
  const [findingFilter, setFindingFilter] = useState<FindingFilter>("all");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [findingsOpen, setFindingsOpen] = useState(false);
  const [findingsView, setFindingsView] = useState<FindingsView>("summary");
  const [telemetry, setTelemetry] = useState<Telemetry | null>(null);
  const [page, setPage] = useState(0);
  const [checking, setChecking] = useState(false);
  const [connectionStatus, setConnectionStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState("");
  const [error, setError] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [sessionTitle, setSessionTitle] = useState("");
  const [sessions, setSessions] = useState<Session[]>([]);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyBusy, setHistoryBusy] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const reviewController = useRef<AbortController | null>(null);
  const submitting = useRef(false);
  const settingsMenu = useRef<HTMLDivElement>(null);
  const settingsPanel = useRef<HTMLDivElement>(null);
  const [expired, setExpired] = useState(false);
  const [rescan, setRescan] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const [remember, setRemember] = useState(() => readConnectionSettings().saved);
  const [connectionSaved, setConnectionSaved] = useState(() => readConnectionSettings().saved);
  const trustedOrigin = useRef(localUI ? localOrigin : window.location.origin);
  const automaticLogin = localUI && apiBase === localOrigin && !apiKey.trim();
  const [guestMode, setGuestMode] = useState(false);
  const [guestChecked, setGuestChecked] = useState(false);
  const advanced = guestMode && !apiKey.trim();

  useEffect(() => {
    if (automaticLogin || apiKey.trim()) {
      setGuestMode(false);
      return;
    }
    if (guestChecked) return;
    let cancelled = false;
    apiFetch(`${apiBase.replace(/\/$/, "")}/v1/guest/session`, {
      method: "POST",
      signal: AbortSignal.timeout(5000),
    }).then(async (response) => {
      if (cancelled || !response.ok) return;
      const payload = await response.json().catch(() => null);
      if ((payload as { guest?: boolean } | null)?.guest === true) setGuestMode(true);
    }).catch(() => undefined).finally(() => {
      if (!cancelled) setGuestChecked(true);
    });
    return () => { cancelled = true; };
  }, [apiBase, apiKey, automaticLogin, guestChecked]);

  useEffect(() => {
    if (!settingsOpen) return;
    function onPointerDown(event: MouseEvent) {
      const target = event.target as Node;
      if (!settingsMenu.current?.contains(target) && !settingsPanel.current?.contains(target)) {
        setSettingsOpen(false);
      }
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") setSettingsOpen(false);
    }
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [settingsOpen]);

  function backendOrigin() {
    let url: URL;
    try { url = new URL(apiBase.trim()); }
    catch { throw new Error("Enter a valid backend origin."); }
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if ((url.protocol !== "https:" && !(local && url.protocol === "http:")) ||
        url.username || url.password || url.pathname !== "/" || url.search || url.hash ||
        apiBase.trim().replace(/\/$/, "") !== url.origin) {
      throw new Error("Enter an HTTPS origin without a path. HTTP is allowed only on loopback.");
    }
    if (url.origin !== trustedOrigin.current) {
      if (!window.confirm("Send service and review credentials to " + url.origin + "? Only trust a backend you control.")) {
        throw new Error("Connection cancelled.");
      }
      trustedOrigin.current = url.origin;
    }
    return url.origin;
  }

  const headers = (review = false) => {
    backendOrigin();
    const value: Record<string, string> = {};
    if (!guestMode) {
      if (automaticLogin) value["X-Local-UI"] = "1";
      else {
        if (!apiKey.trim()) throw new Error("Enter your service API key to continue.");
        value["X-API-Key"] = apiKey.trim();
      }
    }
    if (review && providerKey.trim()) {
      if (!provider) throw new Error("Choose a provider for the provider key.");
      value["X-Provider"] = provider;
      value["X-Provider-Key"] = providerKey.trim();
    }
    return value;
  };

  function saveConnection() {
    const settings: ConnectionSettings = {
      apiBase: apiBase.trim().replace(/\/$/, ""),
      apiKey: apiKey.trim(),
      provider,
      providerKey: providerKey.trim(),
    };
    try {
      backendOrigin();
      if (remember) window.sessionStorage.setItem(connectionStorageKey, JSON.stringify(settings));
      setConnectionSaved(true);
      setApiBase(settings.apiBase);
      setApiKey(settings.apiKey);
      setProviderKey(settings.providerKey);
      setConnectionStatus("");
      setSettingsOpen(false);
    } catch (error) {
      setConnectionStatus(error instanceof Error ? error.message : "Could not save settings.");
    }
  }

  async function checkConnection() {
    setChecking(true);
    setConnectionStatus("");
    try {
      const checkHeaders = headers();
      const response = await apiFetch(apiBase.trim().replace(/\/$/, "") + "/v1/sessions", {
        headers: checkHeaders, signal: AbortSignal.timeout(10000),
      });
      const payload = await readApiPayload(response);
      if (!response.ok) throw new Error(getErrorMessage(payload));
      if (!Array.isArray((payload as { sessions?: unknown }).sessions)) throw new Error("Unexpected API response.");
      setConnectionStatus(advanced
        ? "Guest access active. The server provider is used for AI answers."
        : automaticLogin
          ? "Local connection verified. AI provider not tested."
          : "Service key accepted. AI provider not tested.");
    } catch (caught) {
      setConnectionStatus(requestErrorMessage(caught, "Connection check failed.", apiBase));
    } finally {
      setChecking(false);
    }
  }

  function markConnectionChanged() {
    setConnectionSaved(false);
    setConnectionStatus("");
    try {
      window.sessionStorage.removeItem(connectionStorageKey);
    } catch {
      // The current in-memory fields remain usable when storage is unavailable.
    }
    setError("");
  }

  async function refreshSessions(requestHeaders: Record<string, string>) {
    const response = await apiFetch(`${apiBase.replace(/\/$/, "")}/v1/sessions`, {
      headers: requestHeaders,
    });
    const payload = await readApiPayload(response);
    if (!response.ok) throw new Error(getErrorMessage(payload));
    setSessions((payload as { sessions: Session[] }).sessions);
  }

  async function toggleHistory() {
    if (historyOpen) {
      setHistoryOpen(false);
      return;
    }
    setError("");
    setHistoryBusy(true);
    try {
      await refreshSessions(headers());
      setHistoryOpen(true);
    } catch (caught) {
      setError(requestErrorMessage(caught, "Could not load session history.", apiBase));
    } finally {
      setHistoryBusy(false);
    }
  }

  async function openSession(session: Session) {
    if (busy) return;
    setError("");
    setBusy(true);
    setStep("Loading saved conversation");
    try {
      const response = await apiFetch(
        `${apiBase.replace(/\/$/, "")}/v1/sessions/${encodeURIComponent(session.id)}/messages`,
        { headers: headers() },
      );
      const payload = await readApiPayload(response);
      if (!response.ok) throw new Error(getErrorMessage(payload));
      const loaded = payload as {
        messages: (ChatEntry & { answer_source?: "readme" | "code" })[];
        source_available?: boolean;
        scan_available?: boolean;
        repository?: RepositoryScan | null;
      };
      const repository = loaded.scan_available === true ? loaded.repository ?? null : null;
      let lastQuestion = "";
      const restored: ChatEntry[] = loaded.messages.map(message => {
        if (message.role === "user") lastQuestion = message.content;
        return {
          ...message,
          source: message.answer_source ?? message.source ?? "code",
          question: message.question ?? (message.role === "assistant" ? lastQuestion : undefined),
        };
      });
      setExpired(loaded.source_available === false);
      setMessages(restored);
      setSessionId(session.id);
      setSessionTitle(session.title || "Saved conversation");
      setRepoLabel("");
      setRepo(repository);
      setPage(0);
      setFindings(repository ? repository.static_findings : []);
      setScanAvailable(repository !== null);
      setFindingFilter("all");
      setSeverityFilter("all");
      setShowTests(false);
      setFindingsOpen(false);
      setFindingsView("summary");
      setAnswer("");
      setTelemetry(null);
      setHistoryOpen(false);
      setStep("");
    } catch (caught) {
      setError(requestErrorMessage(caught, "Could not load this conversation.", apiBase));
      setStep("");
    } finally {
      setBusy(false);
    }
  }

  async function ingest(event: FormEvent) {
    event.preventDefault();
    setError("");
    setBusy(true);
    setStep("Ingesting repository");
    setHistoryOpen(false);
    const nextLabel = repositoryLabel(repoUrl.trim(), file);
    try {
      const requestHeaders = headers();
      const body = new FormData();
      if (rescan) body.append("rescan", "true");
      if (file) body.append("file", file);
      else body.append("url", repoUrl.trim());
      const response = await apiFetch(`${apiBase.replace(/\/$/, "")}/v1/repos/ingest`, {
        method: "POST",
        headers: requestHeaders,
        body,
      });
      const payload = await readApiPayload(response);
      if (!response.ok) throw new Error(getErrorMessage(payload));
      const data = payload as Ingest;
      setExpired(false);
      setRescan(false);
      setRepoLabel(nextLabel);
      setMessages([]);
      setFindingFilter("all");
      setSeverityFilter("all");
      setAnswer("");
      setSessionId("");
      setSessionTitle("");
      setRepo(data);
      setPage(0);
      setFindings(data.static_findings);
      setScanAvailable(true);
      setFindingFilter("all");
      setSeverityFilter("all");
      setShowTests(false);
      setFindingsOpen(false);
      setFindingsView("summary");
      setTelemetry(data.telemetry);
      setStep("");
    } catch (caught) {
      setError(requestErrorMessage(caught, "Repository ingestion failed.", apiBase));
      setStep("");
    } finally {
      setBusy(false);
    }
  }

  async function submitQuestion(question: string, overrideDepth?: Depth) {
    const trimmed = question.trim();
    const rawDraft = question;
    if (!trimmed || (!repo && !sessionId) || busy || submitting.current || expired) return;
    submitting.current = true;
    const usedDepth = overrideDepth ?? depth;
    setError("");
    setQuery("");
    setMessages((current) => [...current, { role: "user", content: trimmed }]);
    setAnswer("");
    setBusy(true);
    setStep("Preparing relevant evidence");
    setHistoryOpen(false);
    const controller = new AbortController();
    reviewController.current = controller;
    const timeout = window.setTimeout(() => controller.abort("timeout"), 915000);
    try {
      const requestHeaders = { ...headers(true), "Content-Type": "application/json" };
      const response = await apiFetch(`${apiBase.replace(/\/$/, "")}/v1/agent/ask`, {
        method: "POST",
        headers: requestHeaders,
        signal: controller.signal,
        body: JSON.stringify({
          ...(repo ? { repo_id: repo.repo_id } : {}),
          ...(sessionId ? { session_id: sessionId } : {}),
          query: trimmed,
          include_tests: showTests,
          ...(mode === "auto" ? {} : { mode }),
          depth: usedDepth,
        }),
      });
      if (!response.ok) {
        const payload = await readApiPayload(response);
        throw new Error(getErrorMessage(payload));
      }
      if (!response.body) throw new Error("The API did not return a review stream.");
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let streamed = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer = (buffer + decoder.decode(value, { stream: true })).replace(/\r\n/g, "\n");
        let boundary = buffer.indexOf("\n\n");
        while (boundary >= 0) {
          const block = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          let eventType = "message";
          const dataLines: string[] = [];
          for (const line of block.split("\n")) {
            if (line.startsWith("event:")) eventType = line.slice(6).trim();
            if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
          }
          if (dataLines.length) {
            const payload = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
            if (eventType === "step") setStep(progress[String(payload.name)] ?? "Reviewing code");
            if (eventType === "token") {
              streamed += String(payload.text ?? "");
              setAnswer(streamed);
            }
            if (eventType === "result") {
              const result = payload as unknown as ReviewResult;
              if (typeof result.answer !== "string" || !Array.isArray(result.findings)) {
                throw new Error("Invalid review result. Please retry.");
              }
              setAnswer(result.answer);
              setTelemetry(result.telemetry);
              if (result.session_id) setSessionId(result.session_id);
              if (!sessionTitle) setSessionTitle(trimmed.slice(0, 80));
              setMessages((current) => [...current, {
                role: "assistant",
                content: result.answer,
                findings: result.findings,
                source: result.answer_source,
                question: trimmed,
              }]);
              void refreshSessions(headers()).catch(() => undefined);
              setStep("");
              void reader.cancel().catch(() => undefined);
              return;
            }
            if (eventType === "error") {
              throw new Error(getErrorMessage({
                detail: payload.detail ?? "Review failed.",
                status_code: payload.status_code,
                provider: payload.provider,
              }));
            }
          }
          boundary = buffer.indexOf("\n\n");
        }
      }
      throw new Error("The review ended before a result arrived. Please retry.");
    } catch (caught) {
      setQuery(rawDraft);
      setMessages(current => current.slice(0, -1));
      setAnswer("");
      setError(controller.signal.aborted
        ? (controller.signal.reason === "timeout" ? "Review timed out. Try again." : "Review cancelled.")
        : requestErrorMessage(caught, "Review request failed.", apiBase));
      setStep("");
    } finally {
      submitting.current = false;
      clearTimeout(timeout);
      controller.abort();
      reviewController.current = null;
      setBusy(false);
    }
  }

  function ask(event: FormEvent) {
    event.preventDefault();
    void submitQuestion(query);
  }

  const included = findings.filter(f => showTests || !testFile(f.file) || (f.category === "secret" && !f.rule?.startsWith("gitleaks:generic-")));
  const skipped = [...new Set([...(repo?.scanners_skipped ?? []), ...(telemetry?.scanners_skipped ?? [])])];
  const visibleFindings = included
    .filter((finding) => matchesFindingFilter(finding, findingFilter))
    .filter((finding) => severityFilter === "all" || finding.severity === severityFilter)
    .sort((left, right) => severityRank(left.severity) - severityRank(right.severity));

  const totalPages = Math.max(1, Math.ceil(visibleFindings.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages - 1);
  const pageFindings = visibleFindings.slice(
    currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE
  );
  const firstShown = visibleFindings.length ? currentPage * PAGE_SIZE + 1 : 0;
  const lastShown = Math.min((currentPage + 1) * PAGE_SIZE, visibleFindings.length);
  const criticalCount = included.filter((finding) => finding.severity === "critical").length;
  const highCount = included.filter((finding) => finding.severity === "high").length;
  const severityCounts = severityOrder
    .map((severity) => ({ severity, count: included.filter((f) => f.severity === severity).length }))
    .filter((item) => item.count > 0);
  const summaryTop = [...included]
    .sort((left, right) => severityRank(left.severity) - severityRank(right.severity))
    .slice(0, 3);
  const suggestionTotal = included.filter((finding) => !matchesFindingFilter(finding, "all")).length;

  const suggestions = new Map<string, Finding[]>();
  for (const finding of included) {
    if (matchesFindingFilter(finding, "all")) continue;
    if (severityFilter !== "all" && finding.severity !== severityFilter) continue;
    const group = `${finding.rule || finding.category} · ${finding.file}`;
    const items = suggestions.get(group) ?? [];
    items.push(finding);
    suggestions.set(group, items);
  }

  function openFindings(view: FindingsView, severity: SeverityFilter = "all") {
    setFindingsOpen(true);
    setFindingsView(view);
    setFindingFilter("all");
    setSeverityFilter(severity);
    setPage(0);
  }

  return (
    <main className="shell" data-theme={dark ? "dark" : "light"}>
      <header className="topbar">
        <a className="brand" href="#top" aria-label="Code Review Team home">
          <span className="brand-mark">CRT</span>
          <span>Code Review Team</span>
        </a>
        <div className="connection-menu" ref={settingsMenu}>
          <button type="button" className="connection-menu-toggle" aria-expanded={settingsOpen} onClick={() => setSettingsOpen((open) => !open)}>{advanced ? "Advanced settings" : "API connection"}</button>
          {settingsOpen && <div className="connection-panel" ref={settingsPanel} role="dialog" aria-label={advanced ? "Advanced settings" : "API connection settings"}>
            {advanced ? <>
              <p>Guest access is active. The server provider is used for AI answers; provider keys are optional.</p>
              <div className="provider-row">
                <label>Provider<select value={provider} onChange={(event) => { setProvider(event.target.value); setProviderKey(""); markConnectionChanged(); }}><option value="">Server key</option><option value="gemini">Gemini</option><option value="groq">Groq</option><option value="openrouter">OpenRouter</option></select></label>
                <label>{provider ? `${provider === "gemini" ? "Gemini" : provider === "groq" ? "Groq" : "OpenRouter"} API key` : "Provider API key"}<input type="password" autoComplete="off" value={providerKey} onChange={(event) => { setProviderKey(event.target.value); markConnectionChanged(); }} /></label>
              </div>
              <details><summary>Use a service API key</summary>
                <label>Backend API address<input value={apiBase} onChange={(event) => { setApiBase(event.target.value); setApiKey(""); setProviderKey(""); markConnectionChanged(); }} /></label>
                <label>Service API key<input type="password" autoComplete="off" value={apiKey} onChange={(event) => { setApiKey(event.target.value); markConnectionChanged(); }} /></label>
              </details>
            </> : <>
              <label>Backend API address<input value={apiBase} onChange={(event) => { setApiBase(event.target.value); setApiKey(""); setProviderKey(""); markConnectionChanged(); }} /></label>
              <label>Service API key<input placeholder={automaticLogin ? "Automatic on this computer" : ""} type="password" autoComplete="off" value={apiKey} onChange={(event) => { setApiKey(event.target.value); markConnectionChanged(); }} /></label>
              <div className="provider-row">
                <label>Provider<select value={provider} onChange={(event) => { setProvider(event.target.value); setProviderKey(""); markConnectionChanged(); }}><option value="">Server key</option><option value="gemini">Gemini</option><option value="groq">Groq</option><option value="openrouter">OpenRouter</option></select></label>
                <label>{provider ? `${provider === "gemini" ? "Gemini" : provider === "groq" ? "Groq" : "OpenRouter"} API key` : "Provider API key"}<input type="password" autoComplete="off" value={providerKey} onChange={(event) => { setProviderKey(event.target.value); markConnectionChanged(); }} /></label>
              </div>
              {automaticLogin ? <p>VS Code handles local sign-in. Keep Server key to use the configured provider.</p> : <p>Your service key unlocks scans and saved sessions. Ask the server owner for one. For local setup, run <code>uv run python scripts/create_api_key.py create --label local</code> in backend. A provider key is only needed for AI when the server has none.</p>}
            </>}
            <label><input type="checkbox" checked={remember} onChange={e => { setRemember(e.target.checked); markConnectionChanged(); }} /> Remember keys in this tab after reload</label>
            <div className="connection-save-row">
              <button type="button" className="connection-save" disabled={checking} onClick={checkConnection}>{checking ? "Checking…" : "Check connection"}</button>
              <button className="connection-save" type="button" onClick={saveConnection}>{connectionSaved ? "Saved" : "Save settings"}</button>
              <button type="button" onClick={() => { setApiKey(""); setProviderKey(""); setRemember(false); markConnectionChanged(); }}>Forget keys</button>
              {connectionSaved && <span role="status">{remember ? "Saved for this tab" : "Saved until reload"}</span>}
            </div>
            {connectionStatus && <p role="status">{connectionStatus}</p>}
          </div>}
        </div>
        <button className="theme-button" type="button" onClick={() => setDark((current) => !current)} aria-pressed={dark}>{dark ? "Light" : "Dark"}</button>
        <button className="history-button" type="button" onClick={toggleHistory} disabled={historyBusy || busy} aria-expanded={historyOpen}>
          {historyBusy ? "Loading…" : historyOpen ? "Close history" : "Sessions"}
        </button>
        {historyOpen && <div className="history-popover" role="dialog" aria-label="Saved sessions">
          <div className="history-title"><strong>Saved sessions</strong><button type="button" onClick={() => setHistoryOpen(false)} aria-label="Close session history">×</button></div>
          {sessions.length ? sessions.map((session) => <button className="history-item" key={session.id} type="button" onClick={() => void openSession(session)}><span>{session.title || "Untitled conversation"}</span><small>{session.message_count} messages · {new Date(session.updated_at * 1000).toLocaleDateString()}</small></button>) : <p className="history-empty">No saved conversations yet.</p>}
        </div>}
      </header>

      <section className={repo || sessionId ? "hero compact" : "hero"} id="top">
        {!repo && !sessionId && <><p className="eyebrow">Repository understanding · code evidence · review</p><h1>REVIEW<br />THE REAL<br /><em>CODE.</em></h1></>}
        <form className="ingest-form" onSubmit={ingest}>
          <div className="source-switch">
            <label className={!file ? "source selected" : "source"}>
              <input type="radio" checked={!file} onChange={() => { setFile(null); if (fileInput.current) fileInput.current.value = ""; }} /> GitHub URL
            </label>
            <button type="button" className={file ? "source selected" : "source"} onClick={() => fileInput.current?.click()}>
              ZIP upload {file ? `· ${file.name}` : ""}
            </button>
            {repo && <label><input type="checkbox" checked={rescan} onChange={e => setRescan(e.target.checked)} /> Run checks again</label>}
            <input ref={fileInput} className="visually-hidden" type="file" accept=".zip,application/zip" onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
          </div>
          <div className="url-row">
            <input aria-label="Public GitHub repository URL" placeholder="https://github.com/owner/repository" value={repoUrl} onChange={(event) => setRepoUrl(event.target.value)} disabled={Boolean(file)} />
            <button className="primary-button" type="submit" disabled={busy || (!file && !repoUrl.trim())}>{busy && !repo ? "Scanning…" : "Analyze →"}</button>
          </div>
          <div className="ingest-foot"><span>Public GitHub repositories or ZIP archives up to 50 MB</span>{step && <span className="step-state" role="status"><i />{step}</span>}</div>
        </form>
      </section>

      {error && <div className="error-banner" role="alert">{error}<button onClick={() => setError("")} aria-label="Dismiss message">×</button></div>}

      {(repo || sessionId) && <>
        {repo && <>
        <section className="repo-strip" aria-label="Repository summary">
          <div><span className="strip-label">REPOSITORY</span><strong>{repoLabel || repo.repo_id}</strong><code>{repo.commit_sha.slice(0, 12)}</code></div>
          <div><span className="strip-label">FILES</span><strong>{repo.file_count}</strong></div>
          <div><span className="strip-label">LANGUAGES</span><strong>{languageSummary(repo.languages)}</strong></div>
          <div><span className="strip-label">SCAN</span><strong>{skipped.length ? "Partial" : repo.cache_hit ? "Cached" : "Complete"}</strong></div>
        </section>

        <div className="pipeline"><span className={step.includes("Ingest") ? "pipeline-active" : ""}>01 · INGEST</span><b /> <span className={step.toLowerCase().includes("evidence") ? "pipeline-active" : ""}>02 · INDEX &amp; SCAN</span><b /> <span className={busy ? "pipeline-active" : ""}>03 · AGENT REVIEW</span>{step && <small>{step}</small>}</div>
        </>}

        <section className="workbench">
          <aside className="findings-panel">
            <div className="panel-heading"><div><span className="eyebrow">{repo ? "SOURCE EVIDENCE" : "SESSION FINDINGS"}</span><h2>Repository overview</h2></div>
              {findingsOpen && findingsView === "detailed" && (repo || scanAvailable) && <span className="count">{visibleFindings.length}</span>}
            </div>
            <p className="overview-text">{repo?.overview?.trim() || (scanAvailable ? "No repository overview was available for this scan." : "Scan report unavailable. The conversation is still available.")}</p>
            <div className="overview-discovery">
              {criticalCount > 0 && <button type="button" className="overview-alert" onClick={() => openFindings("detailed", "critical")}>{criticalCount} critical finding{criticalCount === 1 ? "" : "s"}</button>}
              {skipped.length > 0 && <details><summary>Skipped checks ({skipped.length})</summary>
                <ul>{skipped.map((reason, i) => <li key={i}>{reason}</li>)}</ul></details>}
            </div>
            <button type="button" className="overview-action" aria-expanded={findingsOpen} aria-controls="findings-section" onClick={() => { setFindingsOpen((open) => !open); setPage(0); }}>View findings →</button>

            {findingsOpen && <div className="findings-section" id="findings-section">
              <div className="view-switch" role="group" aria-label="Findings view">
                <button type="button" className={findingsView === "summary" ? "view-option active" : "view-option"} aria-pressed={findingsView === "summary"} onClick={() => { setFindingsView("summary"); setPage(0); }}>Summary</button>
                <button type="button" className={findingsView === "detailed" ? "view-option active" : "view-option"} aria-pressed={findingsView === "detailed"} onClick={() => { setFindingsView("detailed"); setPage(0); }}>Detailed findings</button>
              </div>

              {findingsView === "summary" ? <div className="findings-summary">
                <p>{!repo && !scanAvailable ? "Scan report unavailable. The conversation is still available." : included.length
                  ? `${included.length} scanner finding${included.length === 1 ? "" : "s"}${skipped.length ? " in a partial scan" : ""}.`
                  : "No findings were returned for this repository scan."}</p>
                {severityCounts.length > 0 && <ul className="summary-counts">{severityCounts.map(({ severity, count }) => <li key={severity}><span className={`severity ${severity}`}>{severity}</span><strong>{count}</strong></li>)}</ul>}
                {summaryTop.length > 0 && <ul className="summary-list">{summaryTop.map((finding, index) => <li key={`${finding.file}:${finding.line_start}:${index}`}><span className={`severity ${finding.severity}`}>{finding.severity}</span> <code>{finding.file}:{finding.line_start}</code><p>{finding.explanation}</p></li>)}</ul>}
                {criticalCount + highCount > 0 && <p>Highest priority: {criticalCount} critical, {highCount} high severity.</p>}
                {suggestionTotal > 0 && <p>{suggestionTotal} suggestion{suggestionTotal === 1 ? "" : "s"} are kept separate from scanner findings.</p>}
                <button type="button" className="connection-save" onClick={() => { setFindingsView("detailed"); setPage(0); }}>Open detailed findings</button>
              </div> : <>
                <nav className="finding-filters" aria-label="Filter findings">
                  {findingFilters.map((filter) => {
                    const count = included.filter((finding) => matchesFindingFilter(finding, filter.id)).length;
                    return <button key={filter.id} type="button" className={findingFilter === filter.id ? "finding-filter active" : "finding-filter"} aria-pressed={findingFilter === filter.id} onClick={() => { setFindingFilter(filter.id); setPage(0); }}>{filter.label}<span>{count}</span></button>;
                  })}
                </nav>
                <label className="severity-select">Severity
                  <select aria-label="Filter by severity" value={severityFilter} onChange={(event) => { setSeverityFilter(event.target.value as SeverityFilter); setPage(0); }}>
                    {severityFilters.map((filter) => <option key={filter.id} value={filter.id}>{filter.label}</option>)}
                  </select>
                </label>
                <label className="severity-select"><input type="checkbox" checked={showTests} onChange={e => { setShowTests(e.target.checked); setPage(0); }} />Show tests</label>
                <div className="findings-list">
                  {pageFindings.length ? pageFindings.map((finding, index) => (
                    <article className="finding" key={`${finding.file}:${finding.line_start}:${index}`}>
                      <div className="finding-top"><span className={`severity ${finding.severity}`}>{finding.severity}</span><span className="category">{finding.category}{["complexity", "maintainability", "lint"].includes(finding.category) && " advisory"}{testFile(finding.file) && " · test"}</span></div>
                      <a className="file-cite" href={`#finding-${currentPage * PAGE_SIZE + index}`}>{finding.file}:{finding.line_start}{finding.line_end !== finding.line_start ? `–${finding.line_end}` : ""}</a>
                      <p>{finding.explanation}</p>
                      <pre id={`finding-${currentPage * PAGE_SIZE + index}`}><code>{finding.evidence_snippet}</code></pre>
                      {finding.category === "complexity" && <div className="complexity"><div><b>Time</b><code>{finding.big_o_time ?? "Estimate unavailable"}</code></div><div><b>Space</b><code>{finding.big_o_space ?? "Estimate unavailable"}</code></div>{finding.what && <p><b>What</b> {finding.what}</p>}{finding.where && <p><b>Where</b> {finding.where}</p>}{finding.how && <p><b>How</b> {finding.how}</p>}{finding.assumptions && <p><b>Assumptions</b> {finding.assumptions}</p>}</div>}
                    </article>
                  )) : <div className="empty-state"><span className="empty-rule" /><p>{!repo && !scanAvailable ? "Scan report unavailable. The conversation is still available." : findings.length ? "No findings in this category." : "No findings were returned for this repository scan."}</p></div>}
                </div>
                {visibleFindings.length > PAGE_SIZE && <div className="pagination-row">
                  <span>{firstShown}–{lastShown} of {visibleFindings.length}</span>
                  <div><button type="button" disabled={currentPage === 0} onClick={() => setPage((value) => Math.max(0, value - 1))}>Previous</button><span>Page {currentPage + 1} of {totalPages}</span><button type="button" disabled={currentPage >= totalPages - 1} onClick={() => setPage((value) => Math.min(totalPages - 1, value + 1))}>Next</button></div>
                </div>}
                {suggestions.size > 0 && <details className="scanner-details">
                  <summary>Suggestions</summary>
                  {Array.from(suggestions, ([group, items]) => <details key={group}>
                    <summary>{group} ({items.length})</summary>
                    <ul>{items.map(f => <li key={f.line_start}>Line {f.line_start} · {f.category}: {f.explanation}{f.big_o_time && ` (Time ${f.big_o_time}${f.big_o_space ? `, Space ${f.big_o_space}` : ""})`}</li>)}</ul>
                  </details>)}
                </details>}
                {repo && (repo.scanners_ran.length > 0) && <details className="scanner-details"><summary>Scanner coverage</summary><p>Ran: {repo.scanners_ran.join(", ") || "None"}</p></details>}
              </>}
            </div>}
          </aside>

          <section className="chat-panel" aria-label="Repository questions">
            <div className="chat-header"><div><span className="eyebrow">{sessionTitle || "REPOSITORY SESSION"}</span><h2>Ask the code</h2></div><span className="session-state">{sessionId ? "Session saved" : "Ready"}</span></div>
            <div className="chat-body" aria-live="polite">
              {messages.length === 0 && !answer ? <div className="chat-welcome"><div className="prompt-mark">/</div><h3>Start with a question.</h3><div className="suggestions">{["What does this project implement?", "Review security issues", "Explain the main performance risks"].map((suggestion) => <button key={suggestion} type="button" disabled={busy || expired} onClick={() => void submitQuestion(suggestion)}>{suggestion}<span>↗</span></button>)}</div></div> : <>{messages.map((message, index) => <div className={`message ${message.role}`} key={`${message.role}-${index}`}><span>{message.role === "user" ? "YOU" : "REVIEW TEAM"}</span>{message.role === "user" ? <p>{message.content}</p> : <>
                <Markdown skipHtml disallowedElements={["img"]}>{message.content}</Markdown>
                {message.source === "readme" && <div className="readme-note"><span>From README · not checked against code</span><button type="button" disabled={busy || expired} onClick={() => void submitQuestion(message.question ?? "", "in_depth")}>Search the code</button></div>}
                {!!message.findings?.length && <details><summary>Answer findings ({message.findings.length})</summary>
                  <ul>{message.findings.map((finding, i) => <li key={i}>
                    <strong>{finding.file}:{finding.line_start}</strong> · {finding.severity}
                    <p>{finding.explanation}</p><pre>{finding.evidence_snippet}</pre>
                  </li>)}</ul></details>}
              </>}</div>)}{answer && !messages.some((message) => message.role === "assistant" && message.content === answer) && <div className="message assistant"><span>REVIEW TEAM</span><Markdown skipHtml disallowedElements={["img"]}>{answer}</Markdown></div>}{busy && !answer && <div className="thinking"><i />{step || "Reviewing repository evidence"}</div>}</>}
            </div>
            {expired && <p role="status">Source expired. Analyze the same repository revision or upload the ZIP again, then reopen this conversation.</p>}
            {busy && reviewController.current && <button className="cancel-review" type="button" onClick={() => reviewController.current?.abort()}>Cancel review</button>}
            <div className="ask-controls">
              <div className="depth-switch" role="group" aria-label="Answer depth">
                <button type="button" className={depth === "quick" ? "depth-option active" : "depth-option"} aria-pressed={depth === "quick"} disabled={busy} onClick={() => setDepth("quick")}>Quick · README</button>
                <button type="button" className={depth === "in_depth" ? "depth-option active" : "depth-option"} aria-pressed={depth === "in_depth"} disabled={busy} onClick={() => setDepth("in_depth")}>In-depth · Code</button>
              </div>
              <label className="review-mode">Review mode
                <select value={mode} onChange={event => { const next = event.target.value as Mode; setMode(next); if (!["auto", "summary", "qa"].includes(next)) setDepth("in_depth"); }} disabled={busy}>
                  {modes.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
                </select>
              </label>
            </div>
            <form className="ask-form" onSubmit={ask}><textarea aria-label="Ask about this repository" placeholder="Ask about the implementation…" value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) { event.preventDefault(); event.currentTarget.form?.requestSubmit(); } }} disabled={busy || expired} rows={2} /><button className="send-button" aria-label="Send question" type="submit" disabled={expired || busy || !query.trim()}>↑</button><span className="ask-hint">Enter to send · Shift + Enter for new line</span></form>
          </section>
        </section>

        {telemetry && <footer className="telemetry">[ LATENCY: {(telemetry.latency_ms / 1000).toFixed(2)}s · FIRST RESPONSE CHUNK: {telemetry.ttft_ms == null ? "NOT MEASURED" : `${(telemetry.ttft_ms / 1000).toFixed(2)}s`} · CALLS: {telemetry.llm_calls} · TOKENS: {telemetry.tokens_in == null || telemetry.tokens_out == null ? "NOT MEASURED" : `${telemetry.tokens_in + telemetry.tokens_out}`} · CACHE: {telemetry.cache_hit ? "HIT" : "MISS"} ]</footer>}
      </>}
      <footer className="page-footer"><span>CODE REVIEW TEAM</span><span>Evidence from the submitted implementation</span></footer>
    </main>
  );
}
