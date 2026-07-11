import React, { useState, useEffect, useRef } from 'react';
import {
  Shield, Activity, Database, AlertTriangle, CheckCircle2,
  XCircle, Terminal, Users, Lock, RefreshCw, FileText, Check, AlertCircle, Upload, Search
} from 'lucide-react';

const API_BASE = import.meta.env.VITE_API_BASE || "http://127.0.0.1:8002";
const WS_BASE = import.meta.env.VITE_WS_BASE || `${API_BASE.replace(/^http/, "ws")}/ws`;
const STATIC_API_KEY = (import.meta.env.VITE_AEGIS_API_KEY || "").trim();

// Dev identity used to obtain a bearer token from the backend dev-login seam.
// The CAB/SRE-Lead role can both trigger incidents and record consent.
// In production this is replaced by an OIDC/SSO login redirect.
const DEV_USER = "sre-lead@aegis.local";

export default function App() {
  // Connection states
  const [backendOnline, setBackendOnline] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);

  // Data plane resources loaded from API
  const [cmdb, setCmdb] = useState(null);
  const [runbooks, setRunbooks] = useState(null);
  const [history, setHistory] = useState([]);
  const [auditTrail, setAuditTrail] = useState([]);
  const [auditValid, setAuditValid] = useState(true);
  const [okfValidating, setOkfValidating] = useState(false);
  const [okfHealth, setOkfHealth] = useState({
    checked: false,
    ok: false,
    exists: false,
    filesChecked: 0,
    errors: [],
    okfDir: "",
    lastChecked: "",
  });

  // Active Simulation states
  const [incidentActive, setIncidentActive] = useState(false);
  const [incidentId, setIncidentId] = useState(null);
  const [simulationStatus, setSimulationStatus] = useState("Idle"); // Idle, Active, AwaitingConsent, Executing, Verifying, Complete, RolledBack
  const [simulateSloFail, setSimulateSloFail] = useState(false);

  // Dynamic simulation values
  const [dbDiskUsage, setDbDiskUsage] = useState(45);
  const [dbStatus, setDbStatus] = useState("healthy");
  const [activeActions, setActiveActions] = useState([]); // Evaluated decisions
  const [busEvents, setBusEvents] = useState([]);
  const [slackMessages, setSlackMessages] = useState([]);
  const [orchestratorLogs, setOrchestratorLogs] = useState([]);
  const [currentOrchestratorStep, setCurrentOrchestratorStep] = useState(null);

  // Web socket and message routing
  const socketRef = useRef(null);
  const slackEndRef = useRef(null);
  const busEndRef = useRef(null);

  // Auth: bearer token obtained from the backend. Kept in a ref so async
  // callbacks (fetch/WebSocket) always read the latest value.
  const [authToken, setAuthToken] = useState(null);
  const tokenRef = useRef(null);
  const apiKeyRef = useRef(STATIC_API_KEY || null);
  const authReady = Boolean(authToken || apiKeyRef.current);

  // Confidential Compute Sandbox (TEE virtual interface) state.
  const [sandboxMode, setSandboxMode] = useState("prompt"); // prompt | search | compute | open
  const [sandboxPrompt, setSandboxPrompt] = useState("");
  const [sandboxResult, setSandboxResult] = useState(null);
  const [sandboxRunning, setSandboxRunning] = useState(false);
  const [openProvider, setOpenProvider] = useState("local"); // local | openai | gemini
  const [openStatus, setOpenStatus] = useState(null);
  const [sandboxHistory, setSandboxHistory] = useState([]);
  const [sandboxPendingApprovals, setSandboxPendingApprovals] = useState([]);
  const [sandboxApprovalBusy, setSandboxApprovalBusy] = useState(false);

  // Plain-English security model.
  const [securityModel, setSecurityModel] = useState(null);
  const [showSecurity, setShowSecurity] = useState(true);

  // Multi-tenant context (SaaS/PaaS): which tenant + plan this session is scoped to.
  const [tenantInfo, setTenantInfo] = useState(null);

  // Full-system attestation chain (hardware -> boot -> software -> GPU).
  const [attChain, setAttChain] = useState(null);
  const [attestationBootstrapBusy, setAttestationBootstrapBusy] = useState(false);
  const [attestationBootstrapMsg, setAttestationBootstrapMsg] = useState(null);

  // Which top-level tab is showing (new-user friendly navigation).
  const [activeTab, setActiveTab] = useState('overview'); // overview | sandbox | incident | ingestion | audit

  // Browser-based ingestion state.
  const [ingestionDataset, setIngestionDataset] = useState('cmdb');
  const [ingestionFile, setIngestionFile] = useState(null);
  const [ingestionBusy, setIngestionBusy] = useState(false);
  const [ingestionFeedback, setIngestionFeedback] = useState(null);
  const [okfStage, setOkfStage] = useState('draft');
  const [okfFile, setOkfFile] = useState(null);
  const [okfBusy, setOkfBusy] = useState(false);
  const [okfFeedback, setOkfFeedback] = useState(null);
  const [ingestionStatus, setIngestionStatus] = useState(null);
  const [pdfFile, setPdfFile] = useState(null);
  const [pdfTitle, setPdfTitle] = useState('');
  const [pdfTags, setPdfTags] = useState('');
  const [pdfBusy, setPdfBusy] = useState(false);
  const [pdfFeedback, setPdfFeedback] = useState(null);
  const [knowledgeSearchQuery, setKnowledgeSearchQuery] = useState('');
  const [knowledgeSearchBusy, setKnowledgeSearchBusy] = useState(false);
  const [knowledgeSearchOutput, setKnowledgeSearchOutput] = useState('');

  // One-time welcome tour (dismissed flag stored in localStorage).
  const [showWelcome, setShowWelcome] = useState(() => {
    try { return !localStorage.getItem('aegis_seen_welcome'); } catch { return true; }
  });
  const dismissWelcome = () => {
    try { localStorage.setItem('aegis_seen_welcome', '1'); } catch {}
    setShowWelcome(false);
  };

  // fetch wrapper that attaches the Authorization header and retries once on token expiry.
  const _withAuthHeader = (options = {}) => {
    const headers = { ...(options.headers || {}) };
    if (tokenRef.current) {
      headers["Authorization"] = `Bearer ${tokenRef.current}`;
    } else if (apiKeyRef.current) {
      headers["X-API-Key"] = apiKeyRef.current;
    }
    return { ...options, headers };
  };

  const authFetch = async (path, options = {}) => {
    await ensureAuth();
    let res = await fetch(`${API_BASE}${path}`, _withAuthHeader(options));
    if (res.status !== 401) return res;

    // If API key mode is active, there is nothing to refresh.
    if (!tokenRef.current) {
      return res;
    }

    // Token expired/invalid -> clear and mint a fresh one once.
    tokenRef.current = null;
    setAuthToken(null);
    try {
      await ensureAuth(true);
    } catch {
      return res;
    }
    res = await fetch(`${API_BASE}${path}`, _withAuthHeader(options));
    return res;
  };

  // Obtain (or reuse) a bearer token via the dev-login seam.
  const ensureAuth = async (forceRefresh = false) => {
    if (tokenRef.current && !forceRefresh) return tokenRef.current;

    // Strict profile fallback: allow static API key auth when dev-login is disabled.
    if (apiKeyRef.current) {
      const who = await fetch(`${API_BASE}/api/control/whoami`, {
        headers: { "X-API-Key": apiKeyRef.current },
      });
      if (who.ok) {
        const data = await who.json().catch(() => ({}));
        const tenantId = data?.tenant?.tenant_id || data?.tenant_id || "default";
        const plan = data?.tenant?.plan || data?.plan || "free";
        setTenantInfo({ tenant_id: tenantId, plan });
        return "api-key";
      }
    }

    const res = await fetch(`${API_BASE}/auth/dev-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: DEV_USER })
    });
    if (!res.ok) throw new Error(`dev-login failed: ${res.status}`);
    const data = await res.json();
    tokenRef.current = data.access_token;
    setAuthToken(data.access_token);
    if (data.tenant_id) setTenantInfo({ tenant_id: data.tenant_id, plan: data.plan });
    return data.access_token;
  };

  const getWsTicket = async () => {
    await ensureAuth();
    const res = await authFetch(`/auth/ws-ticket`, { method: "POST" });
    if (!res.ok) throw new Error(`ws-ticket failed: ${res.status}`);
    const data = await res.json();
    return data.ticket;
  };

  const validateOkfBundle = async (silent = false) => {
    try {
      if (!silent) setOkfValidating(true);
      await ensureAuth();
      const res = await authFetch(`/api/okf/validate`);
      if (!res.ok) throw new Error(`OKF validate failed: ${res.status}`);
      const val = await res.json();
      setOkfHealth({
        checked: true,
        ok: Boolean(val.ok),
        exists: Boolean(val.exists),
        filesChecked: Number(val.files_checked || 0),
        errors: Array.isArray(val.errors) ? val.errors : [],
        okfDir: val.okf_dir || "",
        lastChecked: new Date().toLocaleTimeString(),
      });
    } catch (e) {
      setOkfHealth((prev) => ({
        ...prev,
        checked: true,
        ok: false,
        errors: [`Validation request failed: ${e.message || "unknown error"}`],
        lastChecked: new Date().toLocaleTimeString(),
      }));
    } finally {
      if (!silent) setOkfValidating(false);
    }
  };

  const readFileAsText = (file) => new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("Unable to read selected file."));
    reader.readAsText(file);
  });

  const readFileAsBase64 = (file) => new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = String(reader.result || "");
      const commaIndex = dataUrl.indexOf(",");
      if (commaIndex < 0) {
        reject(new Error("Unable to encode selected file."));
        return;
      }
      resolve(dataUrl.slice(commaIndex + 1));
    };
    reader.onerror = () => reject(new Error("Unable to read selected PDF file."));
    reader.readAsDataURL(file);
  });

  const parseApiError = async (res) => {
    try {
      const payload = await res.json();
      if (typeof payload?.detail === "string") return payload.detail;
      if (payload?.detail && typeof payload.detail === "object") {
        if (typeof payload.detail.message === "string") return payload.detail.message;
        return JSON.stringify(payload.detail);
      }
      if (typeof payload?.message === "string") return payload.message;
      return JSON.stringify(payload);
    } catch {
      return `Request failed with status ${res.status}`;
    }
  };

  const parseApiErrorPayload = (payload, status) => {
    if (typeof payload?.detail === "string") return payload.detail;
    if (payload?.detail && typeof payload.detail === "object") {
      if (typeof payload.detail.message === "string") return payload.detail.message;
      try {
        return JSON.stringify(payload.detail);
      } catch {
        return `Request failed with status ${status}`;
      }
    }
    if (typeof payload?.message === "string") return payload.message;
    try {
      return JSON.stringify(payload);
    } catch {
      return `Request failed with status ${status}`;
    }
  };

  const loadIngestionStatus = async () => {
    try {
      await ensureAuth();
      const res = await authFetch(`/api/ingestion/status`);
      if (!res.ok) return;
      setIngestionStatus(await res.json());
    } catch (e) {
      console.error(e);
    }
  };

  const handleDataPlaneIngestion = async () => {
    if (!ingestionFile || ingestionBusy) return;
    setIngestionBusy(true);
    setIngestionFeedback(null);
    try {
      await ensureAuth();
      const raw = await readFileAsText(ingestionFile);
      const document = JSON.parse(raw);
      const res = await authFetch(`/api/ingestion/data-plane`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          dataset: ingestionDataset,
          document,
          reindex: true,
        }),
      });
      if (!res.ok) {
        const detail = await parseApiError(res);
        throw new Error(detail);
      }
      const data = await res.json();
      setIngestionFeedback({
        kind: 'success',
        text: `Uploaded ${ingestionDataset} successfully to ${data.path}.`,
      });
      await loadData();
      await loadIngestionStatus();
    } catch (e) {
      setIngestionFeedback({
        kind: 'error',
        text: `Upload failed: ${e.message || "unknown error"}`,
      });
    } finally {
      setIngestionBusy(false);
    }
  };

  const handleOkfIngestion = async () => {
    if (!okfFile || okfBusy) return;
    setOkfBusy(true);
    setOkfFeedback(null);
    try {
      await ensureAuth();
      const markdown = await readFileAsText(okfFile);
      const res = await authFetch(`/api/ingestion/okf`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file_name: okfFile.name,
          markdown,
          stage: okfStage,
          replace_existing: true,
          reindex: true,
        }),
      });
      if (!res.ok) {
        const detail = await parseApiError(res);
        throw new Error(detail);
      }
      const data = await res.json();
      setOkfFeedback({
        kind: 'success',
        text: `Uploaded OKF document to ${data.path}.`,
      });
      await validateOkfBundle(false);
      await loadIngestionStatus();
    } catch (e) {
      setOkfFeedback({
        kind: 'error',
        text: `OKF upload failed: ${e.message || "unknown error"}`,
      });
    } finally {
      setOkfBusy(false);
    }
  };

  const handlePdfIngestion = async () => {
    if (!pdfFile || pdfBusy) return;
    setPdfBusy(true);
    setPdfFeedback(null);
    try {
      await ensureAuth();
      const fileContentB64 = await readFileAsBase64(pdfFile);
      const tags = pdfTags
        .split(",")
        .map((tag) => tag.trim())
        .filter(Boolean);

      const res = await authFetch(`/api/ingestion/pdf`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file_name: pdfFile.name,
          file_content_b64: fileContentB64,
          title: pdfTitle.trim(),
          tags,
          reindex: true,
        }),
      });
      if (!res.ok) {
        const detail = await parseApiError(res);
        throw new Error(detail);
      }
      const data = await res.json();
      setPdfFeedback({
        kind: 'success',
        text: `Indexed PDF "${data.title}" (${data.page_count} pages, ${data.text_chars} chars).`,
      });
      await loadIngestionStatus();
    } catch (e) {
      setPdfFeedback({
        kind: 'error',
        text: `PDF upload failed: ${e.message || "unknown error"}`,
      });
    } finally {
      setPdfBusy(false);
    }
  };

  const handleKnowledgeSearch = async () => {
    if (!knowledgeSearchQuery.trim() || knowledgeSearchBusy) return;
    setKnowledgeSearchBusy(true);
    setKnowledgeSearchOutput('');
    try {
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/tee/session/compute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "search",
          prompt: knowledgeSearchQuery.trim(),
          environment: "production",
        }),
      });
      if (!res.ok) {
        const detail = await parseApiError(res);
        throw new Error(detail);
      }
      const data = await res.json();
      setKnowledgeSearchOutput(String(data.output || "No results."));
    } catch (e) {
      setKnowledgeSearchOutput(`Search failed: ${e.message || "unknown error"}`);
    } finally {
      setKnowledgeSearchBusy(false);
    }
  };

  // Load initial data
  const loadData = async () => {
    try {
      const healthRes = await fetch(`${API_BASE}/api/health`);
      if (healthRes.ok) {
        setBackendOnline(true);

        // Ensure we hold a valid token before hitting protected endpoints.
        await ensureAuth();

        // Fetch DB data planes
        const cmdbRes = await authFetch(`/api/cmdb`);
        const rbRes = await authFetch(`/api/runbooks`);
        const histRes = await authFetch(`/api/history`);
        const auditRes = await authFetch(`/api/audit/trail`);

        if (cmdbRes.ok) setCmdb(await cmdbRes.json());
        if (rbRes.ok) setRunbooks(await rbRes.json());
        if (histRes.ok) setHistory(await histRes.json());
        if (auditRes.ok) setAuditTrail(await auditRes.json());
        await validateOkfBundle(true);
      } else {
        setBackendOnline(false);
      }
    } catch (e) {
      setBackendOnline(false);
    }
  };

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 5000);
    return () => clearInterval(interval);
  }, []);

  // Set up WebSocket
  useEffect(() => {
    if (!backendOnline || !authReady) return;

    const connectWs = async () => {
      // Uses ws-ticket where available; legacy token mode is development-only.
      const wsTicket = await getWsTicket().catch(() => null);
      const socketUrl = wsTicket
        ? `${WS_BASE}?ticket=${encodeURIComponent(wsTicket)}`
        : `${WS_BASE}?token=${encodeURIComponent(authToken)}`;
      const socket = new WebSocket(socketUrl);
      socketRef.current = socket;

      socket.onopen = () => {
        setWsConnected(true);
        console.log("WebSocket connection established");
      };

      socket.onmessage = (event) => {
        try {
          const raw = JSON.parse(event.data);
          if (raw.type === "BUS_EVENT") {
            const newEvent = {
              event_type: raw.event_type,
              sender: raw.sender,
              data: raw.data,
              timestamp: new Date(raw.timestamp * 1000).toLocaleTimeString()
            };

            setBusEvents((prev) => [newEvent, ...prev]);

            // Router: Handle specific event actions
            if (raw.event_type === "SLACK_NOTIFICATION") {
              setSlackMessages((prev) => [...prev, raw.data]);
            }
            else if (raw.event_type === "INCIDENT_DETECTED") {
              setIncidentActive(true);
              setIncidentId(raw.data.incident_id);
              setDbDiskUsage(raw.data.value);
              setDbStatus("critical");
              setSimulationStatus("Active");
              setActiveActions([]);
              setOrchestratorLogs([]);
              setCurrentOrchestratorStep(null);
            }
            else if (raw.event_type === "GOVERNANCE_VERDICT") {
              setActiveActions((prev) => {
                const enrichedVerdict = {
                  ...raw.data.verdict,
                  incident_id: raw.data.incident_id,
                };
                // Ensure no duplicates
                if (prev.some(a => a.action_hash === enrichedVerdict.action_hash && a.incident_id === enrichedVerdict.incident_id)) {
                  return prev;
                }
                return [...prev, enrichedVerdict];
              });
            }
            else if (raw.event_type === "REMEDIATION_PROPOSED") {
              setSimulationStatus("AwaitingConsent");
            }
            else if (raw.event_type === "REMEDIATION_APPROVED") {
              setSimulationStatus("Executing");
            }
            else if (raw.event_type === "JIT_CREDENTIALS_ACCEPTED") {
              setOrchestratorLogs((prev) => [...prev, { type: "system", text: "Execution credential accepted and verified by policy." }]);
            }
            else if (raw.event_type === "ORCHESTRATOR_STEP") {
              const d = raw.data;
              setCurrentOrchestratorStep({ current: d.step, total: d.total, cmd: d.command });
              setOrchestratorLogs((prev) => [...prev, { type: "exec", text: d.message }]);
            }
            else if (raw.event_type === "SLO_VERIFICATION") {
              const d = raw.data;
              setSimulationStatus("Verifying");
              setOrchestratorLogs((prev) => [...prev, { type: "verify", text: d.result.message }]);
              setDbDiskUsage(d.value);
            }
            else if (raw.event_type === "ROLLBACK_EXECUTION") {
              const d = raw.data;
              setOrchestratorLogs((prev) => [...prev, { type: "rollback", text: d.message }]);
            }
            else if (raw.event_type === "INCIDENT_CLOSED") {
              const d = raw.data;
              setSimulationStatus(d.success ? "Complete" : "RolledBack");
              setDbStatus(d.success ? "healthy" : "warning");
              setIncidentActive(false);
              // Refresh audit trail instantly
              authFetch(`/api/audit/trail`).then(r => r.json()).then(t => setAuditTrail(t));
            }
          }
        } catch (e) {
          console.error("Error processing websocket payload:", e);
        }
      };

      socket.onclose = () => {
        setWsConnected(false);
        setTimeout(connectWs, 3000); // Retry connection
      };
    };

    connectWs();
    return () => {
      if (socketRef.current) socketRef.current.close();
    };
  }, [backendOnline, authToken, authReady]);

  // Scroll mock Slack to bottom
  useEffect(() => {
    slackEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [slackMessages]);

  // Trigger incident
  const handleTriggerIncident = async () => {
    if (!backendOnline) return;
    setActiveTab('incident');
    setBusEvents([]);
    setSlackMessages([]);
    setOrchestratorLogs([]);
    setActiveActions([]);
    try {
      await ensureAuth();
      await authFetch(`/api/incident/trigger`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value: 98.0 })
      });
    } catch (e) {
      console.error(e);
    }
  };

  // Submit consent Gateway approval.
  // NOTE: approver identity is derived server-side from the verified token.
  const handleConsent = async (incidentId, actionId, actionHash, approved) => {
    try {
      await ensureAuth();
      await authFetch(`/governance/record-consent`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          incident_id: incidentId,
          action_hash: actionHash,
          action_id: actionId,
          approved: approved,
          simulate_slo_fail: simulateSloFail
        })
      });
    } catch (e) {
      console.error(e);
    }
  };

  // Verify Audit logs
  const verifyLogs = async () => {
    try {
      const res = await authFetch(`/api/audit/verify`);
      const val = await res.json();
      // Backend now returns { chain_valid, anchors_valid }.
      setAuditValid(Boolean(val.chain_valid) && Boolean(val.anchors_valid));
    } catch (e) {
      console.error(e);
    }
  };

  // Run a prompt/search/computation inside the TEE virtual interface.
  const runConfidential = async (approvalIdOrEvent = "") => {
    if (
      approvalIdOrEvent &&
      typeof approvalIdOrEvent === "object" &&
      typeof approvalIdOrEvent.preventDefault === "function"
    ) {
      approvalIdOrEvent.preventDefault();
    }
    const approvalId = typeof approvalIdOrEvent === "string" ? approvalIdOrEvent : "";
    if (!sandboxPrompt.trim() || sandboxRunning) return;
    setSandboxRunning(true);
    try {
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/tee/session/compute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: sandboxMode,
          prompt: sandboxPrompt,
          environment: "development",
          provider: sandboxMode === "open" ? openProvider : "",
          approval_id: approvalId || "",
        }),
      });
      if (!res.ok) {
        const detail = await parseApiError(res);
        throw new Error(detail);
      }
      const data = await res.json();
      const normalized = { ...data };
      const outputText =
        typeof normalized.output === "string" ? normalized.output.trim() : "";
      if (!outputText) {
        if (typeof normalized.message === "string" && normalized.message.trim()) {
          normalized.output = normalized.message;
        } else if (Array.isArray(normalized.reason_codes) && normalized.reason_codes.length > 0) {
          normalized.output = normalized.reason_codes.join("\n");
        } else {
          normalized.output = "Request completed, but backend returned no textual output.";
        }
      }
      setSandboxResult(normalized);
      await loadSandboxHistory();
    } catch (e) {
      setSandboxResult({ status: "error", output: `Request failed: ${e.message || "unknown error"}` });
    } finally {
      setSandboxRunning(false);
    }
  };

  const reviewSandboxApproval = async (approved) => {
    if (!sandboxResult?.approval_id || sandboxApprovalBusy) return;
    setSandboxApprovalBusy(true);
    try {
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/tee/session/approval`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          approval_id: sandboxResult.approval_id,
          approved: Boolean(approved),
        }),
      });
      if (!res.ok) {
        const detail = await parseApiError(res);
        throw new Error(detail);
      }

      if (!approved) {
        setSandboxResult({
          status: "denied",
          mode: sandboxMode,
          output: "Denied by user. This sandbox request was blocked before execution.",
          reason_codes: sandboxResult.reason_codes || ["DENIED_BY_USER"],
        });
        await loadSandboxHistory();
        return;
      }

      // Approved path: execute once using the granted approval token.
      await runConfidential(sandboxResult.approval_id);
    } catch (e) {
      setSandboxResult({
        status: "error",
        output: `Approval step failed: ${e.message || "unknown error"}`,
      });
    } finally {
      setSandboxApprovalBusy(false);
    }
  };

  // Wipe the in-memory confidential sessions for this identity.
  const purgeConfidential = async () => {
    try {
      await ensureAuth();
      await authFetch(`/api/security-agent/tee/session/purge`, { method: "POST" });
      setSandboxResult(null);
      await loadSandboxHistory();
    } catch (e) {
      console.error(e);
    }
  };

  // Load the plain-English security model.
  const loadSecurityModel = async () => {
    try {
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/security/explain`);
      if (res.ok) {
        const data = await res.json();
        setSecurityModel(data.overview);
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Load open-mode capability (which providers can answer anything).
  const loadOpenStatus = async () => {
    try {
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/tee/open/status`);
      if (res.ok) setOpenStatus(await res.json());
    } catch (e) {
      console.error(e);
    }
  };

  // Load the full-system attestation chain.
  const loadAttChain = async () => {
    try {
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/tee/attestation/chain`);
      if (res.ok) {
        const data = await res.json();
        setAttChain(data.attestation_chain);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const bootstrapLocalAttestation = async () => {
    try {
      setAttestationBootstrapBusy(true);
      setAttestationBootstrapMsg(null);
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/tee/attestation/bootstrap-local`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          regenerate_bundle: true,
          require_gpu: true,
          strict_provider_evidence: true,
          require_software_gate: true,
          disable_nonce_one_time: true,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(parseApiErrorPayload(data, res.status));
      if (data?.attestation_chain) setAttChain(data.attestation_chain);
      setAttestationBootstrapMsg({
        kind: "success",
        text: "Local CPU + GPU attestation bundle loaded and verified.",
      });
      await loadAttChain();
    } catch (e) {
      setAttestationBootstrapMsg({
        kind: "error",
        text: e?.message || "Unable to configure local attestation.",
      });
    } finally {
      setAttestationBootstrapBusy(false);
    }
  };

  const loadSandboxHistory = async () => {
    try {
      await ensureAuth();
      const res = await authFetch(`/api/security-agent/tee/session/history?limit=25`);
      if (!res.ok) return;
      const data = await res.json();
      setSandboxHistory(Array.isArray(data.history) ? data.history : []);
      setSandboxPendingApprovals(Array.isArray(data.pending_approvals) ? data.pending_approvals : []);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    if (backendOnline && authReady) {
      loadSecurityModel();
      loadOpenStatus();
      loadAttChain();
      loadIngestionStatus();
      loadSandboxHistory();
    }
  }, [backendOnline, authToken, authReady]);

  // ---- Friendly mode metadata for the sandbox ----
  const SANDBOX_MODES = [
    { id: 'prompt', label: '💬 Ask (private)', hint: 'Ask a question answered from local knowledge — nothing leaves.' },
    { id: 'search', label: '🔎 Search', hint: 'Search the private knowledge base inside the boundary.' },
    { id: 'compute', label: '🧮 Calculate', hint: 'Do math locally, e.g. (1200 * 0.15) + 340 / 8.' },
    { id: 'open', label: '🌐 Open — any question', hint: 'Answer anything. Pick who answers below.' },
  ];
  const activeModeHint = SANDBOX_MODES.find((m) => m.id === sandboxMode)?.hint || '';

  // =====================================================================
  //  PANEL BUILDING BLOCKS (reused across tabs)
  // =====================================================================

  const sandboxPanel = (
    <div className="glass-panel" style={{ display: 'flex', flexDirection: 'column' }}>
      <div className="section-title">
        <span><Lock size={16} style={{ verticalAlign: '-2px', color: '#a78bfa' }} /> Confidential Compute Sandbox</span>
        <span style={{ fontSize: '0.7rem', color: '#a78bfa', fontFamily: 'monospace' }}>SEALED ENVIRONMENT</span>
      </div>

      <div className="panel-hint">
        A private "sealed room" for AI. Type a question, search, or calculation — it runs
        <strong style={{ color: '#c4b5fd' }}> inside a protected boundary</strong>. In the default modes nothing you
        type leaves, and the words are never written to a log.
      </div>

      {/* Mode selector */}
      <div style={{ display: 'flex', gap: '0.4rem', marginBottom: '0.35rem', flexWrap: 'wrap' }}>
        {SANDBOX_MODES.map((m) => (
          <button
            key={m.id}
            onClick={() => setSandboxMode(m.id)}
            className="btn"
            style={{
              padding: '0.3rem 0.7rem', fontSize: '0.75rem',
              background: sandboxMode === m.id ? 'rgba(167, 139, 250, 0.2)' : 'rgba(255,255,255,0.04)',
              border: `1px solid ${sandboxMode === m.id ? 'rgba(167, 139, 250, 0.5)' : 'rgba(255,255,255,0.08)'}`,
              color: sandboxMode === m.id ? '#c4b5fd' : '#9ca3af',
            }}
          >
            {m.label}
          </button>
        ))}
      </div>
      <div style={{ fontSize: '0.72rem', color: '#6b7280', marginBottom: '0.6rem' }}>{activeModeHint}</div>

      {/* Open-mode provider selector + honesty banner */}
      {sandboxMode === 'open' && (
        <div style={{ marginBottom: '0.6rem' }}>
          <div style={{ fontSize: '0.72rem', color: '#9ca3af', marginBottom: '0.35rem' }}>Who should answer?</div>
          <div style={{ display: 'flex', gap: '0.4rem', marginBottom: '0.4rem', flexWrap: 'wrap' }}>
            {[
              { id: 'local', label: 'Local (sealed)', sealed: true },
              { id: 'confidential', label: 'Confidential TEE', sealed: true },
              { id: 'openai', label: 'OpenAI', sealed: false },
              { id: 'gemini', label: 'Gemini', sealed: false },
            ].map((p) => {
              const info = openStatus?.providers?.[p.id];
              const disabled = p.id !== 'local' && !(info && info.available);
              const disabledReasons = Array.isArray(info?.reason_codes) ? info.reason_codes : [];
              return (
                <button
                  key={p.id}
                  onClick={() => !disabled && setOpenProvider(p.id)}
                  disabled={disabled}
                  title={
                    disabled
                      ? `Locked: ${disabledReasons.length ? disabledReasons.join(', ') : 'enable it on the backend (set API key / attestation / enclave)'}`
                      : (info?.note || '')
                  }
                  className="btn"
                  style={{
                    padding: '0.25rem 0.6rem', fontSize: '0.72rem',
                    opacity: disabled ? 0.45 : 1, cursor: disabled ? 'not-allowed' : 'pointer',
                    background: openProvider === p.id ? 'rgba(167,139,250,0.2)' : 'rgba(255,255,255,0.04)',
                    border: `1px solid ${openProvider === p.id ? 'rgba(167,139,250,0.5)' : 'rgba(255,255,255,0.08)'}`,
                    color: p.sealed ? '#34d399' : '#fbbf24',
                  }}
                >
                  {disabled ? '🔒 ' : p.sealed ? '✅ ' : '☁️ '}{p.label}
                </button>
              );
            })}
          </div>
          {openProvider === 'local' ? (
            <div style={{ fontSize: '0.68rem', color: '#34d399' }}>
              ✅ Sealed: answered inside the boundary. No external LLM or cloud sees this.
            </div>
          ) : openProvider === 'confidential' ? (
            <div style={{ fontSize: '0.68rem', color: '#34d399' }}>
              🔐 A general LLM answers, but the prompt is AES-256-GCM encrypted and only ciphertext leaves —
              decrypted only inside a hardware-attested enclave. The model host cannot read your data.
            </div>
          ) : (
            <div style={{ fontSize: '0.68rem', color: '#fbbf24' }}>
              🛡️ Pseudonymization Vault: sensitive values (emails, cards, SSNs, keys…) are swapped for
              tokens like <code>[EMAIL_1]</code> <em>inside</em> the boundary. Only the pseudonymized prompt
              reaches {openProvider === 'openai' ? 'OpenAI' : 'Gemini'}; the answer is re-hydrated locally.
              Your sensitive values are not sent — only the question's structure.
            </div>
          )}
          {/* Helpful note when everything but Local is locked */}
          {openStatus && !openStatus.cloud_egress_enabled && openProvider !== 'confidential' && (
            <div style={{ fontSize: '0.64rem', color: '#6b7280', marginTop: '0.3rem' }}>
              Grey/🔒 options are off by design. To turn them on, set the provider API key and
              <code> AEGIS_TEE_OPEN_ALLOW_EXTERNAL=true</code> on the backend (Confidential needs a running enclave).
              {Array.isArray(openStatus?.cloud_gate?.reason_codes) && openStatus.cloud_gate.reason_codes.length > 0 && (
                <span>
                  {' '}Current gate: <code>{openStatus.cloud_gate.reason_codes.join(', ')}</code>
                </span>
              )}
            </div>
          )}
        </div>
      )}

      <textarea
        value={sandboxPrompt}
        onChange={(e) => setSandboxPrompt(e.target.value)}
        placeholder={
          sandboxMode === 'compute'
            ? 'e.g.  (1200 * 0.15) + 340 / 8'
            : sandboxMode === 'search'
            ? 'e.g.  database disk usage incident'
            : sandboxMode === 'open'
            ? 'Ask anything… e.g.  write a haiku about firewalls'
            : 'e.g.  what is the root cause pattern for db capacity alerts?'
        }
        rows={3}
        style={{
          width: '100%', resize: 'vertical', background: '#090d16',
          border: '1px solid rgba(255,255,255,0.1)', borderRadius: '6px',
          color: '#f3f4f6', padding: '0.6rem', fontSize: '0.82rem',
          fontFamily: 'monospace', marginBottom: '0.6rem',
        }}
      />

      <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.75rem' }}>
        <button className="btn btn-primary" onClick={() => runConfidential()} disabled={sandboxRunning || !backendOnline || !sandboxPrompt.trim()}>
          <Terminal size={16} /> {sandboxRunning ? 'Running…' : 'Run inside the sealed room'}
        </button>
        <button className="btn btn-secondary" onClick={purgeConfidential} style={{ fontSize: '0.75rem' }}>
          Wipe session memory
        </button>
      </div>

      {/* Live isolation trust bar */}
      {sandboxResult?.isolation_proof && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', marginBottom: '0.6rem' }}>
          {(() => {
            const ip = sandboxResult.isolation_proof;
            const isConfidential = ip.external?.mode === 'confidential_inference';
            const chips = isConfidential
              ? [
                  { ok: true, text: 'LLM answered' },
                  { ok: true, text: 'AES-256-GCM encrypted' },
                  { ok: true, text: 'Only ciphertext on wire' },
                  { ok: true, text: 'Attested enclave' },
                  { ok: true, text: 'Plaintext never left' },
                ]
              : ip.external_llm_used
              ? [
                  { ok: true, text: `${ip.external?.entities_vaulted ?? 0} values vaulted` },
                  { ok: true, text: `Sensitive values sent: ${ip.external?.sensitive_values_sent ?? 0}` },
                  { ok: true, text: 'Vault stayed local' },
                  { ok: false, text: `Pseudonymized text → ${ip.external?.provider || 'provider'}` },
                  { ok: true, text: 'Answer re-hydrated locally' },
                ]
              : [
                  { ok: ip.inference_location === 'in_boundary_local', text: 'Runs in-boundary' },
                  { ok: !ip.external_llm_used, text: 'No external LLM' },
                  { ok: ip.external_egress_blocked, text: 'Cloud/LLM egress blocked' },
                  { ok: !ip.logging?.content_written_to_audit_log, text: 'No content in logs' },
                  { ok: !ip.data_left_boundary, text: 'Data never left' },
                ];
            return chips.map((c, i) => (
              <span key={i} style={{
                display: 'inline-flex', alignItems: 'center', gap: '0.25rem',
                fontSize: '0.68rem', padding: '0.2rem 0.5rem', borderRadius: '999px',
                background: c.ok ? 'rgba(16,185,129,0.12)' : 'rgba(239,68,68,0.12)',
                border: `1px solid ${c.ok ? 'rgba(16,185,129,0.3)' : 'rgba(239,68,68,0.3)'}`,
                color: c.ok ? '#10b981' : '#ef4444',
              }}>
                {c.ok ? <CheckCircle2 size={11} /> : <XCircle size={11} />} {c.text}
              </span>
            ));
          })()}
        </div>
      )}

      {/* Consent gate for OKF/data-boundary breach risk */}
      {sandboxResult?.status === 'consent_needed' && (
        <div style={{
          marginBottom: '0.65rem',
          borderRadius: '8px',
          border: '1px solid rgba(251,191,36,0.35)',
          background: 'rgba(251,191,36,0.08)',
          padding: '0.65rem 0.7rem',
        }}>
          <div style={{ fontSize: '0.8rem', fontWeight: 700, color: '#fbbf24', marginBottom: '0.35rem' }}>
            OKF / Data Boundary Risk Detected — user decision required
          </div>
          <div style={{ fontSize: '0.73rem', color: '#d1d5db', marginBottom: '0.35rem' }}>
            This request was paused before execution. Review why it was flagged, then approve once or deny.
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem', marginBottom: '0.5rem' }}>
            {(sandboxResult.reason_codes || []).map((reason, idx) => (
              <div key={idx} style={{ fontSize: '0.72rem', color: '#fde68a' }}>• {reason}</div>
            ))}
          </div>
          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <button
              className="btn btn-success"
              onClick={() => reviewSandboxApproval(true)}
              disabled={sandboxApprovalBusy}
              style={{ padding: '0.3rem 0.65rem', fontSize: '0.74rem' }}
            >
              {sandboxApprovalBusy ? 'Approving…' : 'Approve once'}
            </button>
            <button
              className="btn btn-secondary"
              onClick={() => reviewSandboxApproval(false)}
              disabled={sandboxApprovalBusy}
              style={{ padding: '0.3rem 0.65rem', fontSize: '0.74rem' }}
            >
              {sandboxApprovalBusy ? 'Denying…' : 'Deny'}
            </button>
            <span style={{ fontSize: '0.68rem', color: '#a1a1aa', alignSelf: 'center' }}>
              approval#{String(sandboxResult.approval_id || '').slice(0, 16)}
            </span>
          </div>
        </div>
      )}

      {/* Data-transfer explanation */}
      {(sandboxResult?.isolation_proof || sandboxResult?.transfer_preview) && (
        <div style={{
          marginBottom: '0.65rem',
          borderRadius: '8px',
          border: '1px solid rgba(255,255,255,0.09)',
          background: 'rgba(255,255,255,0.02)',
          padding: '0.6rem 0.7rem',
        }}>
          <div style={{ fontSize: '0.76rem', fontWeight: 700, color: '#e5e7eb', marginBottom: '0.3rem' }}>
            Data Transfer Path
          </div>
          {(() => {
            const ip = sandboxResult?.isolation_proof || {};
            const ext = ip?.external || {};
            const provider = ext.provider || sandboxResult?.transfer_preview?.provider || 'local';
            const sealedRelay = ext.mode === 'sealed_relay';
            const confidential = ext.mode === 'confidential_inference';
            const externalUsed = Boolean(ip.external_llm_used);
            // The ONLY thing that matters: did any SENSITIVE value leave?
            const sensitiveLeft = typeof ip.sensitive_data_left_boundary === 'boolean'
              ? ip.sensitive_data_left_boundary
              : Number(ext.sensitive_values_sent || 0) > 0;
            // What crossed the wire (for the middle node label).
            const midLabel = !externalUsed
              ? 'In-boundary execution'
              : confidential
                ? `Provider (${provider}) — ciphertext only`
                : sealedRelay
                  ? `Provider (${provider}) — placeholders only`
                  : `Provider (${provider})`;
            const midColor = sensitiveLeft ? '#fbbf24' : (externalUsed ? '#22d3ee' : '#34d399');
            const badgeText = sensitiveLeft
              ? 'sensitive data left boundary'
              : 'no sensitive data leaves the boundary';
            const badgeBg = sensitiveLeft ? 'rgba(251,191,36,0.12)' : 'rgba(16,185,129,0.12)';
            const badgeFg = sensitiveLeft ? '#fbbf24' : '#10b981';
            return (
              <div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.68rem', color: '#9ca3af' }}>Prompt</span>
                  <span style={{ fontSize: '0.68rem', color: '#4b5563' }}>→</span>
                  <span style={{ fontSize: '0.68rem', color: '#c4b5fd' }}>Vault (pseudonymize)</span>
                  <span style={{ fontSize: '0.68rem', color: '#4b5563' }}>→</span>
                  <span style={{ fontSize: '0.68rem', color: midColor }}>{midLabel}</span>
                  <span style={{ fontSize: '0.68rem', color: '#4b5563' }}>→</span>
                  <span style={{ fontSize: '0.68rem', color: '#c4b5fd' }}>Re-hydrate (local)</span>
                  <span style={{ fontSize: '0.68rem', color: '#4b5563' }}>→</span>
                  <span style={{ fontSize: '0.68rem', color: '#9ca3af' }}>Output</span>
                  <span style={{
                    marginLeft: '0.2rem',
                    fontSize: '0.62rem',
                    padding: '0.1rem 0.4rem',
                    borderRadius: '999px',
                    background: badgeBg,
                    color: badgeFg,
                  }}>
                    {badgeText}
                  </span>
                </div>
                {externalUsed && !sensitiveLeft && (
                  <div style={{ fontSize: '0.66rem', color: '#6b7280', marginTop: '0.35rem' }}>
                    {sealedRelay
                      ? `Only pseudonymized placeholders (e.g. [EMAIL_1]) reached ${provider}. Your ${Number(ext.entities_vaulted || 0)} sensitive value(s) stayed in the vault and were restored locally — 0 sent.`
                      : confidential
                        ? 'Only AES-256-GCM ciphertext crossed the wire; it was decrypted inside an attested enclave. Plaintext never left.'
                        : 'Sensitive values were vaulted before egress.'}
                  </div>
                )}
              </div>
            );
          })()}
        </div>
      )}

      {/* Output terminal */}
      <div style={{
        flex: 1, minHeight: '120px', background: '#05070c',
        border: '1px solid rgba(167,139,250,0.2)', borderRadius: '6px',
        padding: '0.75rem', fontFamily: 'monospace', fontSize: '0.8rem',
        color: '#e5e7eb', overflowY: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-word',
      }}>
        {sandboxResult ? (
          sandboxResult.status === 'denied'
            ? <span style={{ color: '#fca5a5' }}>{`DENIED by TEE gate:\n${(sandboxResult.reason_codes || []).join('\n')}`}</span>
            : sandboxResult.status === 'consent_needed'
              ? <span style={{ color: '#fcd34d' }}>Awaiting user decision. Approve or deny above to continue.</span>
              : (sandboxResult.output || '(no output)')
        ) : (
          <span style={{ color: '#6b7280' }}>Output appears here. Nothing you type leaves this sealed environment (in Local mode).</span>
        )}
      </div>

      {/* Content-free receipt */}
      {sandboxResult?.receipt && (
        <div style={{ marginTop: '0.5rem', fontSize: '0.66rem', color: '#6b7280', fontFamily: 'monospace' }}>
          session {sandboxResult.receipt.session_id} · prompt#{(sandboxResult.receipt.prompt_sha256 || '').slice(0, 12)} · out#{(sandboxResult.receipt.output_sha256 || '').slice(0, 12)}
          <span style={{ color: '#4b5563' }}> (only these one-way hashes are audited — never the text)</span>
        </div>
      )}
      <div style={{ marginTop: '0.75rem', borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: '0.65rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.4rem' }}>
          <span style={{ fontSize: '0.78rem', fontWeight: 700, color: '#e5e7eb' }}>Sandbox History</span>
          <button className="btn btn-secondary" style={{ padding: '0.2rem 0.5rem', fontSize: '0.68rem' }} onClick={loadSandboxHistory}>
            <RefreshCw size={10} /> Refresh
          </button>
        </div>

        {sandboxPendingApprovals.length > 0 && (
          <div style={{
            marginBottom: '0.5rem',
            borderRadius: '8px',
            border: '1px solid rgba(251,191,36,0.25)',
            background: 'rgba(251,191,36,0.06)',
            padding: '0.45rem 0.55rem',
            fontSize: '0.71rem',
            color: '#fde68a',
          }}>
            Pending approvals: {sandboxPendingApprovals.length} (latest #{String(sandboxPendingApprovals[0]?.approval_id || '').slice(0, 12)})
          </div>
        )}

        <div style={{ display: 'grid', gap: '0.35rem', maxHeight: '180px', overflowY: 'auto', paddingRight: '0.2rem' }}>
          {sandboxHistory.length === 0 ? (
            <div style={{ fontSize: '0.72rem', color: '#6b7280' }}>No sandbox history yet.</div>
          ) : (
            sandboxHistory.map((item) => (
              <div key={item.session_id} style={{
                borderRadius: '8px',
                border: '1px solid rgba(255,255,255,0.08)',
                background: 'rgba(255,255,255,0.02)',
                padding: '0.45rem 0.55rem',
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.4rem', marginBottom: '0.2rem' }}>
                  <span style={{ fontSize: '0.7rem', color: '#c4b5fd', fontFamily: 'monospace' }}>
                    {item.mode} · {String(item.session_id || '').slice(0, 14)}
                  </span>
                  <span style={{ fontSize: '0.66rem', color: '#6b7280' }}>
                    {new Date((item.created_at_epoch || 0) * 1000).toLocaleTimeString()}
                  </span>
                </div>
                <div style={{ fontSize: '0.69rem', color: '#d1d5db', marginBottom: '0.15rem' }}>
                  {item.prompt_preview || '(no prompt preview)'}
                </div>
                <div style={{ fontSize: '0.65rem', color: '#9ca3af' }}>
                  {item.sensitive_data_left_boundary
                    ? `Sensitive data via ${item.external_provider || 'provider'}`
                    : item.external_llm_used
                      ? `Placeholders only → ${item.external_provider || 'provider'} (0 sensitive)`
                      : 'No boundary egress'} · {item.output_chars || 0} output chars
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );

  const securityPanel = (
    <div className="glass-panel" style={{ display: 'flex', flexDirection: 'column' }}>
      <div className="section-title">
        <span><Shield size={16} style={{ verticalAlign: '-2px', color: '#3b82f6' }} /> Security in Plain English</span>
        <button
          className="btn btn-secondary"
          style={{ padding: '0.2rem 0.5rem', fontSize: '0.7rem' }}
          onClick={() => setShowSecurity((v) => !v)}
        >
          {showSecurity ? 'Hide' : 'Show'}
        </button>
      </div>

      {showSecurity && (
        <>
          <div style={{ fontSize: '0.85rem', color: '#d1d5db', marginBottom: '0.5rem' }}>
            {securityModel?.headline || 'Loading the safety gates…'}
          </div>
          {securityModel && (
            <div style={{ fontSize: '0.7rem', color: '#9ca3af', marginBottom: '0.6rem' }}>
              {securityModel.active_pillars}/{securityModel.total_pillars} gates enforced · environment: {securityModel.environment}
            </div>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', overflowY: 'auto' }}>
            {(securityModel?.pillars || []).map((p) => (
              <div key={p.key} style={{
                padding: '0.5rem 0.65rem', borderRadius: '6px',
                background: 'rgba(255,255,255,0.02)',
                borderLeft: `3px solid ${p.active ? '#10b981' : '#6b7280'}`,
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                  <span style={{ fontSize: '0.8rem', fontWeight: 600, color: '#f3f4f6' }}>{p.title}</span>
                  <span style={{
                    fontSize: '0.6rem', padding: '0.1rem 0.4rem', borderRadius: '999px', whiteSpace: 'nowrap',
                    background: p.active ? 'rgba(16,185,129,0.12)' : 'rgba(107,114,128,0.15)',
                    color: p.active ? '#10b981' : '#9ca3af',
                  }}>
                    {p.active ? 'ON' : 'off'}
                  </span>
                </div>
                <div style={{ fontSize: '0.72rem', color: '#9ca3af', marginTop: '0.2rem' }}>{p.plain}</div>
              </div>
            ))}
          </div>

          {/* Attestation chain of trust (is the environment itself genuine?) */}
          {attChain && (
            <div style={{ marginTop: '0.85rem', borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: '0.6rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.4rem' }}>
                <span style={{ fontSize: '0.78rem', fontWeight: 600, color: '#f3f4f6' }}>
                  🔗 Attestation chain of trust
                </span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                  <button
                    className="btn btn-secondary"
                    onClick={bootstrapLocalAttestation}
                    disabled={attestationBootstrapBusy}
                    style={{ padding: '0.15rem 0.45rem', fontSize: '0.64rem' }}
                    title="Generate host-bound CPU/GPU attestation docs and load now"
                  >
                    {attestationBootstrapBusy ? 'Configuring...' : 'Configure Local CPU/GPU'}
                  </button>
                  <span style={{
                    fontSize: '0.6rem', padding: '0.1rem 0.4rem', borderRadius: '999px',
                    background: attChain.overall_valid ? 'rgba(16,185,129,0.12)' : 'rgba(239,68,68,0.12)',
                    color: attChain.overall_valid ? '#10b981' : '#ef4444',
                  }}>
                    {attChain.overall_valid ? 'VALID' : 'BROKEN'}
                  </span>
                </div>
              </div>
              {attestationBootstrapMsg && (
                <div style={{
                  marginBottom: '0.4rem',
                  fontSize: '0.68rem',
                  borderRadius: '6px',
                  padding: '0.3rem 0.45rem',
                  border: `1px solid ${attestationBootstrapMsg.kind === 'success' ? 'rgba(16,185,129,0.25)' : 'rgba(239,68,68,0.25)'}`,
                  background: attestationBootstrapMsg.kind === 'success' ? 'rgba(16,185,129,0.08)' : 'rgba(239,68,68,0.08)',
                  color: attestationBootstrapMsg.kind === 'success' ? '#34d399' : '#fca5a5',
                }}>
                  {attestationBootstrapMsg.text}
                </div>
              )}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                {(attChain.layers || []).map((l) => {
                  const label = {
                    hardware_attestation: 'Hardware attestation',
                    boot_chain_measurement: 'Measured boot chain',
                    software_attestation: 'Software (app hash)',
                    gpu_tee_attestation: 'GPU TEE',
                    reference_freshness: 'Reference freshness',
                  }[l.layer] || l.layer;
                  const configured = l.configured !== false && (l.layer !== 'reference_freshness' || l.configured);
                  const ok = l.layer === 'reference_freshness' ? l.fresh : l.ok;
                  const color = !configured ? '#6b7280' : ok ? '#10b981' : '#ef4444';
                  const statusMark = !configured ? '-' : ok ? 'OK' : 'X';
                  let detail = '';
                  if (configured && l.layer === 'hardware_attestation') {
                    detail = [l.provider, l.measurement_prefix ? `m=${l.measurement_prefix}...` : ''].filter(Boolean).join(' | ');
                  } else if (configured && l.layer === 'boot_chain_measurement') {
                    const count = Array.isArray(l.components) ? l.components.length : 0;
                    detail = `${count} components${l.composite_matches === false ? ' | composite mismatch' : ''}`;
                  } else if (configured && l.layer === 'software_attestation') {
                    detail = l.actual_prefix ? `app hash ${l.actual_prefix}...` : '';
                  } else if (configured && l.layer === 'gpu_tee_attestation') {
                    const valid = Number.isFinite(l.valid_devices) ? l.valid_devices : 0;
                    const total = Number.isFinite(l.total_devices) ? l.total_devices : 0;
                    detail = `${valid}/${total} devices valid${l.mode ? ` | mode=${l.mode}` : ''}`;
                  } else if (configured && l.layer === 'reference_freshness') {
                    detail = Number.isFinite(l.age_seconds) ? `age ${l.age_seconds}s` : '';
                  }
                  if (!ok && Array.isArray(l.reasons) && l.reasons.length) {
                    detail = (detail ? `${detail} | ` : '') + l.reasons.slice(0, 2).join('; ');
                  }
                  return (
                    <div key={l.layer} style={{ display: 'flex', flexDirection: 'column', gap: '0.1rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem' }}>
                        <span style={{ color: '#9ca3af' }}>{label}</span>
                        <span style={{ color, fontWeight: 600 }}>
                          {statusMark} {!configured ? 'not configured' : ok ? 'verified' : 'failed'}
                        </span>
                      </div>
                      {detail && (
                        <div style={{ fontSize: '0.64rem', color: '#6b7280' }}>{detail}</div>
                      )}
                    </div>
                  );
                })}
              </div>
              <div style={{ fontSize: '0.64rem', color: '#6b7280', marginTop: '0.35rem' }}>
                Hardware → boot → software → GPU, each hash checked against a fresh known-good reference.
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );

  const topologyPanel = (
    <div className="glass-panel topology-card">
      <div className="section-title">
        <span>📡 Live Service Health & Dependencies</span>
        <span style={{ fontSize: '0.75rem', color: '#9ca3af' }}>Environment: Production</span>
      </div>
      <div className="panel-hint">The (pretend) systems AEGIS is protecting. Watch <code>db-prod-primary</code> go red when a breach is simulated.</div>
      <div className="nodes-container">
        <div className={`node ${dbStatus === 'critical' ? 'critical-error' : ''}`}>
          <div className="node-pulse"></div>
          <div className="node-title">db-prod-primary</div>
          <div className="node-meta">Type: PostgreSQL Master</div>
          <div className="node-meta">Criticality: Tier-0 Critical</div>
          <div className="node-metric" style={{ fontWeight: 'bold' }}>
            Disk Usage: {dbDiskUsage}% {dbDiskUsage >= 95 ? '⚠️ CRITICAL' : '✅ OK'}
          </div>
        </div>
        <div className="node">
          <div className="node-title">db-prod-secondary</div>
          <div className="node-meta">Type: Read Replica</div>
          <div className="node-meta">Criticality: High</div>
          <div className="node-metric">Disk Usage: 90% (Normal)</div>
        </div>
        <div className="node">
          <div className="node-title">api-service</div>
          <div className="node-meta">Type: FastAPI Gateway</div>
          <div className="node-meta">Status: Healthy</div>
          <div className="node-metric">Depends on: db-prod-primary</div>
        </div>
        <div className="node">
          <div className="node-title">payment-worker</div>
          <div className="node-meta">Type: Celery Worker</div>
          <div className="node-meta">Status: Throttling writes</div>
          <div className="node-metric">Sends traffic to: api-service</div>
        </div>
      </div>
    </div>
  );

  const timelinePanel = (
    <div className="glass-panel" style={{ flex: 1, display: 'flex', flexDirection: 'column', minHeight: '350px' }}>
      <div className="section-title">
        <span>🤖 AI Agent Activity Timeline</span>
        <span style={{ fontSize: '0.75rem', color: '#3b82f6', fontFamily: 'monospace' }}>Live Updates</span>
      </div>
      <div className="panel-hint">The AI agents talking to each other in real time: detect → diagnose → propose a fix.</div>
      <div className="timeline-container" style={{ flex: 1 }}>
        {busEvents.length === 0 ? (
          <div style={{ color: '#6b7280', textAlign: 'center', marginTop: '3rem', fontSize: '0.9rem' }}>
            No active security case yet. Click "Simulate Security Breach Alert" to begin.
          </div>
        ) : (
          busEvents.map((evt, idx) => (
            <div key={idx} className={`timeline-item ${idx === 0 ? 'active' : ''} ${evt.event_type.includes('FAIL') || evt.event_type.includes('DENY') ? 'error' : ''}`}>
              <div className="timeline-dot"></div>
              <div className="timeline-header">
                <span className="timeline-sender">🤖 {evt.sender}</span>
                <span>{evt.timestamp}</span>
              </div>
              <div className="timeline-body">
                <div style={{ fontWeight: '600', color: '#60a5fa', marginBottom: '0.2rem', fontSize: '0.8rem' }}>
                  [{evt.event_type}]
                </div>
                <div>
                  {evt.event_type === "INCIDENT_DETECTED" && `Alert: "${evt.data.description}"`}
                  {evt.event_type === "INCIDENT_DIAGNOSED" && `Root Cause: "${evt.data.root_cause}"`}
                  {evt.event_type === "REMEDIATION_PROPOSED_LOG" && evt.data.message}
                  {evt.event_type === "GOVERNANCE_VERDICT" && `Policy decision: ${evt.data.verdict.decision} for ${evt.data.verdict.action_name}`}
                  {evt.event_type === "REMEDIATION_PROPOSED" && `Waiting for human approval: ${evt.data.action.name}`}
                  {evt.event_type === "REMEDIATION_APPROVED" && `Execution started for: ${evt.data.action.name}`}
                  {evt.event_type === "JIT_CREDENTIALS_ACCEPTED" && `One-time execution approval verified. Running steps...`}
                  {evt.event_type === "ORCHESTRATOR_STEP" && evt.data.message}
                  {evt.event_type === "SLO_VERIFICATION" && evt.data.result.message}
                  {evt.event_type === "ROLLBACK_EXECUTION" && evt.data.message}
                  {evt.event_type === "INCIDENT_CLOSED" && `Incident closed. Final check ${evt.data.success ? 'PASSED' : 'FAILED - Rolled Back'}.`}
                </div>
              </div>
            </div>
          ))
        )}
        <div ref={busEndRef} />
      </div>
    </div>
  );

  const executionPanel = (
    <div className="glass-panel">
      <div className="section-title">
        <span>⚙️ Execution Steps & Final Check</span>
      </div>
      <div className="panel-hint">Once a fix is approved, the exact steps run here — then a health check confirms it worked (or rolls back).</div>
      {orchestratorLogs.length === 0 ? (
        <div style={{ color: '#6b7280', fontSize: '0.85rem', padding: '0.5rem 0' }}>
          No execution in progress. Waiting for approval.
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          {currentOrchestratorStep && (
            <div style={{ background: 'rgba(59, 130, 246, 0.1)', padding: '0.75rem', borderRadius: '6px', border: '1px solid rgba(59, 130, 246, 0.2)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', fontWeight: 'bold', marginBottom: '0.35rem' }}>
                <span>RUNNING APPROVED PLAN</span>
                <span>{currentOrchestratorStep.current} / {currentOrchestratorStep.total}</span>
              </div>
              <div style={{ height: '6px', background: 'rgba(255,255,255,0.1)', borderRadius: '3px', overflow: 'hidden' }}>
                <div style={{ height: '100%', background: '#3b82f6', width: `${(currentOrchestratorStep.current / currentOrchestratorStep.total) * 100}%`, transition: 'width 0.3s ease' }} />
              </div>
              <div style={{ fontFamily: 'monospace', fontSize: '0.75rem', marginTop: '0.5rem', color: '#9ca3af' }}>
                $ {currentOrchestratorStep.cmd}
              </div>
            </div>
          )}
          <div style={{ background: '#090d16', border: '1px solid rgba(255,255,255,0.05)', borderRadius: '6px', padding: '0.75rem', height: '140px', overflowY: 'auto', fontFamily: 'monospace', fontSize: '0.8rem' }}>
            {orchestratorLogs.map((log, idx) => (
              <div key={idx} style={{ color: log.type === 'rollback' ? '#ef4444' : log.type === 'verify' ? '#10b981' : '#f3f4f6', marginBottom: '0.25rem' }}>
                <span style={{ color: '#6b7280' }}>&gt;</span> {log.text}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );

  const governancePanel = (
    <div className="glass-panel">
      <div className="section-title">
        <span>🛡️ Policy Decision & Approval</span>
      </div>
      <div className="panel-hint">AEGIS judges every proposed fix: <strong style={{ color: '#10b981' }}>PERMIT</strong>, <strong style={{ color: '#ef4444' }}>DENY</strong>, or <strong style={{ color: '#f59e0b' }}>ask a human</strong>. This is the core of AEGIS.</div>
      {activeActions.length === 0 ? (
        <div style={{ color: '#6b7280', fontSize: '0.85rem' }}>
          Waiting for proposed actions...
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          {activeActions.map((verdict, idx) => (
            <div key={idx} className={`decision-card ${verdict.decision.toLowerCase()}`}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
                <span style={{ fontWeight: 'bold', fontSize: '0.9rem' }}>{verdict.action_name}</span>
                <span className={`decision-badge ${verdict.decision.toLowerCase()}`}>
                  {verdict.decision}
                </span>
              </div>
              <div style={{ fontSize: '0.8rem', color: '#d1d5db', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                <div><strong>Risk Level:</strong> {verdict.risk?.risk_level}</div>
                <div><strong>Impact Score:</strong> {verdict.blast_radius?.score}/100</div>
                <div>
                  <strong>Why this decision:</strong>
                  <ul style={{ paddingLeft: '1.25rem', marginTop: '0.2rem' }}>
                    {verdict.reason_codes.map((code, cidx) => (
                      <li key={cidx} style={{ color: verdict.decision === 'DENY' ? '#fca5a5' : '#fcd34d' }}>{code}</li>
                    ))}
                  </ul>
                </div>
              </div>
              {verdict.decision === "CONSENT_NEEDED" && simulationStatus === "AwaitingConsent" && (
                <div style={{ marginTop: '1rem', borderTop: '1px solid rgba(255,255,255,0.1)', paddingTop: '0.75rem' }}>
                  <div style={{ fontSize: '0.85rem', fontWeight: 'bold', marginBottom: '0.5rem', display: 'flex', alignItems: 'center', gap: '0.4rem', color: '#f59e0b' }}>
                    <Users size={16} />
                    Your call — approve or reject this fix
                  </div>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <button className="btn btn-success" style={{ flex: 1, padding: '0.4rem', fontSize: '0.8rem' }}
                      onClick={() => handleConsent(verdict.incident_id, verdict.action_id, verdict.action_hash, true)}>
                      <Check size={14} /> Approve & Run
                    </button>
                    <button className="btn btn-primary" style={{ flex: 1, padding: '0.4rem', fontSize: '0.8rem' }}
                      onClick={() => handleConsent(verdict.incident_id, verdict.action_id, verdict.action_hash, false)}>
                      <XCircle size={14} /> Reject Action
                    </button>
                  </div>
                </div>
              )}
              {verdict.decision === "PERMIT" && (
                <div style={{ marginTop: '0.75rem', padding: '0.4rem 0.75rem', borderRadius: '4px', background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.2)', fontSize: '0.75rem', fontFamily: 'monospace', color: '#10b981', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  Approved for one-time execution.
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );

  const slackPanel = (
    <div className="glass-panel">
      <div className="section-title">
        <span>💬 Team Notifications (Slack)</span>
        <span style={{ fontSize: '0.75rem', color: '#e01e5a' }}>#sre-alerts</span>
      </div>
      <div className="slack-container">
        <div className="slack-header">
          <span style={{ fontWeight: 'bold', fontSize: '0.85rem' }}>#sre-alerts</span>
          <span style={{ fontSize: '0.7rem', color: '#9ca3af' }}>- Automated incident updates</span>
        </div>
        <div className="slack-messages">
          {slackMessages.length === 0 ? (
            <div style={{ color: '#666', fontSize: '0.8rem', textAlign: 'center', marginTop: '4rem' }}>
              No messages yet.
            </div>
          ) : (
            slackMessages.map((msg, idx) => (
              <div key={idx} className="slack-message">
                <div className="slack-avatar">AE</div>
                <div className="slack-msg-content">
                  <div className="slack-msg-user">
                    AEGIS System <span style={{ fontSize: '0.7rem', fontWeight: 'normal', color: '#666' }}>{new Date().toLocaleTimeString()}</span>
                  </div>
                  <div className="slack-msg-text">{msg.text}</div>
                </div>
              </div>
            ))
          )}
          <div ref={slackEndRef} />
        </div>
      </div>
    </div>
  );

  const okfPanel = (
    <div className="glass-panel">
      <div className="section-title">
        <span>Knowledge Bundle Health</span>
        <button className="btn btn-secondary" style={{ padding: '0.2rem 0.5rem', fontSize: '0.7rem' }}
          onClick={() => validateOkfBundle(false)} disabled={okfValidating || !backendOnline}>
          <RefreshCw size={10} /> {okfValidating ? "Checking..." : "Check Bundle"}
        </button>
      </div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.5rem', background: okfHealth.checked ? (okfHealth.ok ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.1)') : 'rgba(59, 130, 246, 0.1)', border: `1px solid ${okfHealth.checked ? (okfHealth.ok ? 'rgba(16, 185, 129, 0.2)' : 'rgba(239, 68, 68, 0.2)') : 'rgba(59, 130, 246, 0.2)'}`, borderRadius: '6px', marginBottom: '0.5rem', fontSize: '0.8rem' }}>
        <span style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: okfHealth.checked ? (okfHealth.ok ? '#10b981' : '#ef4444') : '#3b82f6' }}>
          {okfHealth.checked ? (okfHealth.ok ? <CheckCircle2 size={16} /> : <AlertCircle size={16} />) : <FileText size={16} />}
          {okfHealth.checked ? (okfHealth.ok ? 'Bundle is valid' : 'Bundle has errors') : 'Bundle not checked yet'}
        </span>
        <span style={{ fontFamily: 'monospace', fontSize: '0.7rem' }}>Files: {okfHealth.filesChecked}</span>
      </div>
      <div style={{ fontSize: '0.75rem', color: '#9ca3af', marginBottom: '0.35rem' }}>Folder: {okfHealth.okfDir || "unavailable"}</div>
      <div style={{ fontSize: '0.75rem', color: '#9ca3af', marginBottom: '0.35rem' }}>Last checked: {okfHealth.lastChecked || "never"}</div>
      {!okfHealth.exists && okfHealth.checked && (
        <div style={{ fontSize: '0.75rem', color: '#f59e0b', marginBottom: '0.35rem' }}>Knowledge bundle folder not found.</div>
      )}
      {okfHealth.errors.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem', fontSize: '0.75rem', color: '#fca5a5' }}>
          {okfHealth.errors.slice(0, 3).map((err, idx) => (<div key={idx}>- {err}</div>))}
        </div>
      )}
    </div>
  );

  const ingestionPanel = (
    <div className="glass-panel" style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
      <div className="section-title">
        <span><Upload size={15} style={{ verticalAlign: '-2px', marginRight: '0.35rem', color: '#3b82f6' }} />Browser Data Ingestion</span>
        <button className="btn btn-secondary" style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }} onClick={loadIngestionStatus}>
          <RefreshCw size={10} /> Refresh
        </button>
      </div>

      <div className="panel-hint">
        Upload JSON, OKF Markdown, or PDFs directly from this page. AEGIS validates first, stores safely,
        and refreshes the local knowledge index so browser search works immediately.
      </div>

      <div style={{ display: 'grid', gap: '0.75rem' }}>
        <div style={{ border: '1px solid rgba(255,255,255,0.08)', borderRadius: '8px', padding: '0.75rem' }}>
          <div style={{ fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.45rem' }}>Data Plane JSON (CMDB / Runbooks / History)</div>
          <div style={{ display: 'flex', gap: '0.55rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <select
              value={ingestionDataset}
              onChange={(e) => setIngestionDataset(e.target.value)}
              style={{
                background: 'rgba(255,255,255,0.04)',
                border: '1px solid rgba(255,255,255,0.12)',
                color: '#e5e7eb',
                borderRadius: '8px',
                padding: '0.45rem 0.55rem',
                minWidth: '180px',
              }}
            >
              <option value="cmdb">cmdb.json</option>
              <option value="runbooks">runbooks.json</option>
              <option value="history">history.json</option>
              <option value="documents">documents.json</option>
            </select>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => setIngestionFile(e.target.files && e.target.files[0] ? e.target.files[0] : null)}
              style={{ color: '#d1d5db', fontSize: '0.8rem' }}
            />
            <button
              className="btn btn-success"
              style={{ padding: '0.4rem 0.75rem', fontSize: '0.76rem' }}
              onClick={handleDataPlaneIngestion}
              disabled={!ingestionFile || ingestionBusy || !backendOnline}
            >
              <Upload size={12} /> {ingestionBusy ? 'Uploading...' : 'Upload JSON'}
            </button>
          </div>
        </div>

        <div style={{ border: '1px solid rgba(255,255,255,0.08)', borderRadius: '8px', padding: '0.75rem' }}>
          <div style={{ fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.45rem' }}>OKF Document Upload (Markdown)</div>
          <div style={{ display: 'flex', gap: '0.55rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <select
              value={okfStage}
              onChange={(e) => setOkfStage(e.target.value)}
              style={{
                background: 'rgba(255,255,255,0.04)',
                border: '1px solid rgba(255,255,255,0.12)',
                color: '#e5e7eb',
                borderRadius: '8px',
                padding: '0.45rem 0.55rem',
                minWidth: '180px',
              }}
            >
              <option value="draft">draft</option>
              <option value="reviewed">reviewed</option>
              <option value="active">active</option>
            </select>
            <input
              type="file"
              accept=".md,text/markdown"
              onChange={(e) => setOkfFile(e.target.files && e.target.files[0] ? e.target.files[0] : null)}
              style={{ color: '#d1d5db', fontSize: '0.8rem' }}
            />
            <button
              className="btn btn-success"
              style={{ padding: '0.4rem 0.75rem', fontSize: '0.76rem' }}
              onClick={handleOkfIngestion}
              disabled={!okfFile || okfBusy || !backendOnline}
            >
              <Upload size={12} /> {okfBusy ? 'Uploading...' : 'Upload Markdown'}
            </button>
          </div>
        </div>

        <div style={{ border: '1px solid rgba(255,255,255,0.08)', borderRadius: '8px', padding: '0.75rem' }}>
          <div style={{ fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.45rem' }}>PDF Upload (Auto-index for Search)</div>
          <div style={{ display: 'grid', gap: '0.55rem' }}>
            <div style={{ display: 'flex', gap: '0.55rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <input
                type="text"
                value={pdfTitle}
                onChange={(e) => setPdfTitle(e.target.value)}
                placeholder="Optional title"
                style={{
                  background: 'rgba(255,255,255,0.04)',
                  border: '1px solid rgba(255,255,255,0.12)',
                  color: '#e5e7eb',
                  borderRadius: '8px',
                  padding: '0.45rem 0.55rem',
                  minWidth: '220px',
                }}
              />
              <input
                type="text"
                value={pdfTags}
                onChange={(e) => setPdfTags(e.target.value)}
                placeholder="Optional tags (comma separated)"
                style={{
                  background: 'rgba(255,255,255,0.04)',
                  border: '1px solid rgba(255,255,255,0.12)',
                  color: '#e5e7eb',
                  borderRadius: '8px',
                  padding: '0.45rem 0.55rem',
                  minWidth: '240px',
                }}
              />
            </div>
            <div style={{ display: 'flex', gap: '0.55rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <input
                type="file"
                accept=".pdf,application/pdf"
                onChange={(e) => setPdfFile(e.target.files && e.target.files[0] ? e.target.files[0] : null)}
                style={{ color: '#d1d5db', fontSize: '0.8rem' }}
              />
              <button
                className="btn btn-success"
                style={{ padding: '0.4rem 0.75rem', fontSize: '0.76rem' }}
                onClick={handlePdfIngestion}
                disabled={!pdfFile || pdfBusy || !backendOnline}
              >
                <Upload size={12} /> {pdfBusy ? 'Indexing...' : 'Upload PDF'}
              </button>
            </div>
          </div>
        </div>

        <div style={{ border: '1px solid rgba(255,255,255,0.08)', borderRadius: '8px', padding: '0.75rem' }}>
          <div style={{ fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.45rem' }}>Search Indexed Knowledge</div>
          <div style={{ display: 'flex', gap: '0.55rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              type="text"
              value={knowledgeSearchQuery}
              onChange={(e) => setKnowledgeSearchQuery(e.target.value)}
              placeholder="Ask or search, e.g. PCI controls for token handling"
              style={{
                background: 'rgba(255,255,255,0.04)',
                border: '1px solid rgba(255,255,255,0.12)',
                color: '#e5e7eb',
                borderRadius: '8px',
                padding: '0.45rem 0.55rem',
                minWidth: '340px',
                flex: 1,
              }}
            />
            <button
              className="btn btn-secondary"
              style={{ padding: '0.4rem 0.75rem', fontSize: '0.76rem' }}
              onClick={handleKnowledgeSearch}
              disabled={!knowledgeSearchQuery.trim() || knowledgeSearchBusy || !backendOnline}
            >
              <Search size={12} /> {knowledgeSearchBusy ? 'Searching...' : 'Search'}
            </button>
          </div>
          {knowledgeSearchOutput && (
            <pre style={{
              marginTop: '0.6rem',
              whiteSpace: 'pre-wrap',
              fontSize: '0.74rem',
              lineHeight: 1.45,
              color: '#d1d5db',
              background: 'rgba(2, 6, 23, 0.55)',
              border: '1px solid rgba(255,255,255,0.08)',
              borderRadius: '8px',
              padding: '0.55rem 0.6rem',
              maxHeight: '220px',
              overflowY: 'auto',
            }}>
              {knowledgeSearchOutput}
            </pre>
          )}
        </div>
      </div>

      {ingestionFeedback && (
        <div style={{
          fontSize: '0.78rem',
          color: ingestionFeedback.kind === 'success' ? '#10b981' : '#fca5a5',
          border: `1px solid ${ingestionFeedback.kind === 'success' ? 'rgba(16,185,129,0.25)' : 'rgba(239,68,68,0.25)'}`,
          background: ingestionFeedback.kind === 'success' ? 'rgba(16,185,129,0.08)' : 'rgba(239,68,68,0.08)',
          borderRadius: '8px',
          padding: '0.55rem 0.65rem',
        }}>
          {ingestionFeedback.text}
        </div>
      )}

      {okfFeedback && (
        <div style={{
          fontSize: '0.78rem',
          color: okfFeedback.kind === 'success' ? '#10b981' : '#fca5a5',
          border: `1px solid ${okfFeedback.kind === 'success' ? 'rgba(16,185,129,0.25)' : 'rgba(239,68,68,0.25)'}`,
          background: okfFeedback.kind === 'success' ? 'rgba(16,185,129,0.08)' : 'rgba(239,68,68,0.08)',
          borderRadius: '8px',
          padding: '0.55rem 0.65rem',
        }}>
          {okfFeedback.text}
        </div>
      )}

      {pdfFeedback && (
        <div style={{
          fontSize: '0.78rem',
          color: pdfFeedback.kind === 'success' ? '#10b981' : '#fca5a5',
          border: `1px solid ${pdfFeedback.kind === 'success' ? 'rgba(16,185,129,0.25)' : 'rgba(239,68,68,0.25)'}`,
          background: pdfFeedback.kind === 'success' ? 'rgba(16,185,129,0.08)' : 'rgba(239,68,68,0.08)',
          borderRadius: '8px',
          padding: '0.55rem 0.65rem',
        }}>
          {pdfFeedback.text}
        </div>
      )}

      {ingestionStatus?.data_plane && (
        <div style={{ fontSize: '0.75rem', color: '#9ca3af', borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: '0.65rem' }}>
          <div style={{ marginBottom: '0.3rem', color: '#d1d5db' }}>Current local file status:</div>
          <div style={{ display: 'grid', gap: '0.2rem' }}>
            {Object.entries(ingestionStatus.data_plane).map(([key, value]) => (
              <div key={key} style={{ fontFamily: 'monospace', fontSize: '0.72rem' }}>
                {key}: {value.exists ? `${value.path} (${value.size_bytes} bytes)` : 'missing'}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );

  const auditPanel = (
    <div className="glass-panel" style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
      <div className="section-title">
        <span>🔒 Tamper-Proof Audit Log</span>
        <button className="btn btn-secondary" style={{ padding: '0.2rem 0.5rem', fontSize: '0.7rem' }} onClick={verifyLogs}>
          <RefreshCw size={10} /> Verify Log
        </button>
      </div>
      <div className="panel-hint">Every decision is chained by hash. Change one entry and the whole chain breaks — so history can't be quietly rewritten.</div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.5rem', background: auditValid ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.1)', border: `1px solid ${auditValid ? 'rgba(16, 185, 129, 0.2)' : 'rgba(239, 68, 68, 0.2)'}`, borderRadius: '6px', marginBottom: '0.5rem', fontSize: '0.8rem' }}>
        <span style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: auditValid ? '#10b981' : '#ef4444' }}>
          {auditValid ? <CheckCircle2 size={16} /> : <AlertCircle size={16} />}
          {auditValid ? 'Audit chain verified' : 'Audit chain broken'}
        </span>
        <span style={{ fontFamily: 'monospace', fontSize: '0.7rem' }}>Entries: {auditTrail.length}</span>
      </div>
      <div className="audit-blocks" style={{ flex: 1, overflowY: 'auto', maxHeight: '320px', paddingRight: '0.25rem' }}>
        {auditTrail.length === 0 ? (
          <div style={{ color: '#6b7280', fontSize: '0.85rem', textAlign: 'center', marginTop: '2rem' }}>No audit entries yet.</div>
        ) : (
          auditTrail.map((block, idx) => (
            <div key={idx} className="audit-block-card">
              <div className="audit-block-meta">
                <span>Entry #{block.index} - {block.agent_id}</span>
                <span>{block.timestamp.split('T')[1].substring(0, 8)}</span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', marginBottom: '0.4rem' }}>
                <div className="audit-block-hash">
                  <span style={{ color: '#6b7280' }}>Record Hash: </span> {block.hash.substring(0, 16)}...{block.hash.substring(block.hash.length - 8)}
                </div>
                <div className="audit-block-prev">
                  <span style={{ color: '#6b7280' }}>Previous Hash: </span> {block.prev_hash.substring(0, 16)}...
                </div>
              </div>
              <div className="audit-block-details">
                <strong>[{block.event_type}]</strong> {block.details?.description || block.details?.message || JSON.stringify(block.details).substring(0, 80)}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );

  const TABS = [
    { id: 'overview', label: 'Overview', icon: '🏠' },
    { id: 'sandbox', label: 'Confidential Sandbox', icon: '🔒' },
    { id: 'incident', label: 'Live Incident Demo', icon: '🚨' },
    { id: 'ingestion', label: 'Data Ingestion', icon: '📥' },
    { id: 'audit', label: 'Security & Audit', icon: '📜' },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', minHeight: '100vh' }}>

      {/* HEADER */}
      <header className="app-header">
        <div className="brand">
          <Shield size={30} style={{ color: '#3b82f6' }} />
          <h1>AEGIS</h1>
          <span style={{ fontSize: '0.8rem', color: '#9ca3af', fontWeight: 400, marginLeft: '0.25rem' }}>
            Safety layer for AI agents
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          <button
            className="btn btn-secondary"
            style={{ padding: '0.35rem 0.7rem', fontSize: '0.8rem' }}
            onClick={() => setShowWelcome(true)}
            title="What is this? Show the welcome guide"
          >
            ? Guide
          </button>
          {tenantInfo && (
            <div className="status-badge" style={{ background: 'rgba(167,139,250,0.12)', border: '1px solid rgba(167,139,250,0.3)', color: '#c4b5fd' }} title="This session is scoped to a tenant (SaaS/PaaS)">
              <Lock size={12} style={{ marginRight: '0.3rem' }} />
              {tenantInfo.tenant_id} · {tenantInfo.plan}
            </div>
          )}
          <div className={`status-badge ${backendOnline ? '' : 'offline'}`}>
            <div className={`status-indicator ${backendOnline ? '' : 'offline'}`}></div>
            {backendOnline ? 'Connected' : 'Offline'}
          </div>
        </div>
      </header>

      {/* WELCOME TOUR (first visit / reopened via ? Guide) */}
      {showWelcome && (
        <div
          onClick={dismissWelcome}
          style={{
            position: 'fixed', inset: 0, zIndex: 1000, background: 'rgba(5,7,12,0.75)',
            backdropFilter: 'blur(4px)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '1.5rem',
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="glass-panel"
            style={{ maxWidth: '540px', width: '100%', padding: '1.75rem' }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.5rem' }}>
              <Shield size={26} style={{ color: '#3b82f6' }} />
              <h2 style={{ fontSize: '1.4rem', fontWeight: 800 }}>Welcome to AEGIS</h2>
            </div>
            <p style={{ color: '#d1d5db', fontSize: '0.95rem', marginBottom: '1rem', lineHeight: 1.55 }}>
              AEGIS is a <strong>safety layer for AI agents</strong>. Agents can investigate problems and propose
              fixes, but nothing runs until AEGIS checks the risk, asks a human when needed, and logs every step.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', marginBottom: '1.25rem' }}>
              {[
                ['🚨', 'Live Incident Demo', 'Simulate a breach and watch agents get governed in real time.'],
                ['🔒', 'Confidential Sandbox', 'Use AI in a sealed room where your data stays protected.'],
                ['📜', 'Security & Audit', 'The safety gates, hardware attestation, and tamper-proof log.'],
              ].map(([emoji, title, desc]) => (
                <div key={title} style={{ display: 'flex', gap: '0.7rem', alignItems: 'flex-start' }}>
                  <span style={{ fontSize: '1.2rem' }}>{emoji}</span>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '0.9rem' }}>{title}</div>
                    <div style={{ fontSize: '0.8rem', color: '#9ca3af' }}>{desc}</div>
                  </div>
                </div>
              ))}
            </div>
            <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
              <button className="btn btn-primary" onClick={() => { setActiveTab('incident'); dismissWelcome(); }}>
                <Activity size={16} /> Run the incident demo
              </button>
              <button className="btn btn-secondary" onClick={() => { setActiveTab('overview'); dismissWelcome(); }}>
                Explore on my own
              </button>
            </div>
          </div>
        </div>
      )}

      {/* TAB NAV */}
      <nav className="tab-nav">
        {TABS.map((t) => (
          <button key={t.id} className={`tab ${activeTab === t.id ? 'active' : ''}`} onClick={() => setActiveTab(t.id)}>
            <span>{t.icon}</span> {t.label}
          </button>
        ))}
      </nav>

      {/* ================= OVERVIEW ================= */}
      {activeTab === 'overview' && (
        <div style={{ paddingBottom: '2.5rem' }}>
          <div className="hero">
            <h2>AI agents can now fix production —<br /><span className="grad">without ever going rogue.</span></h2>
            <p>
              AEGIS is a safety layer that sits between AI agents and your real systems. Agents can investigate and
              propose fixes, but <strong style={{ color: '#e5e7eb' }}>nothing runs</strong> until AEGIS checks the risk,
              asks a human when needed, and writes every step to a tamper-proof log.
            </p>
          </div>

          <div className="section-heading">How this demo works</div>
          <div className="steps">
            {[
              { n: 1, t: 'A problem happens', d: 'We simulate a production incident — a critical database filling up and a suspicious action.' },
              { n: 2, t: 'AI agents investigate', d: 'Agents detect it, find the root cause, and propose 1–2 possible fixes with risk info.' },
              { n: 3, t: 'AEGIS judges each fix', d: 'Unsafe fixes are DENIED. Sensitive ones need your approval. Only safe, approved fixes run.' },
              { n: 4, t: 'Everything is logged', d: 'Each decision is chained by hash into a tamper-proof audit trail you can verify.' },
            ].map((s) => (
              <div key={s.n} className="step-card">
                <div className="step-num">{s.n}</div>
                <h4>{s.t}</h4>
                <p>{s.d}</p>
              </div>
            ))}
          </div>

          <div className="section-heading">Try it yourself</div>
          <div className="action-cards">
            <div className="action-card" onClick={() => setActiveTab('incident')}>
              <div className="emoji">🚨</div>
              <h4>Run the incident demo</h4>
              <p>Trigger a fake breach and watch the agents detect, propose, and get governed in real time.</p>
              <span className="go">Open the demo →</span>
            </div>
            <div className="action-card" onClick={() => setActiveTab('sandbox')}>
              <div className="emoji">🔒</div>
              <h4>Try the sealed sandbox</h4>
              <p>Ask a question or run a calculation inside a private "sealed room" — nothing leaves.</p>
              <span className="go">Open the sandbox →</span>
            </div>
            <div className="action-card" onClick={() => setActiveTab('ingestion')}>
              <div className="emoji">📥</div>
              <h4>Ingest your own data</h4>
              <p>Upload CMDB, runbooks, history, and OKF docs from browser so AEGIS learns your environment.</p>
              <span className="go">Open data ingestion →</span>
            </div>
            <div className="action-card" onClick={() => setActiveTab('audit')}>
              <div className="emoji">📜</div>
              <h4>See the security</h4>
              <p>The six always-on safety gates, the hardware attestation chain, and the tamper-proof log.</p>
              <span className="go">See security →</span>
            </div>
          </div>

          <div className="section-heading">At a glance</div>
          <div className="stat-row">
            <div className="stat-tile">
              <div className="value" style={{ color: backendOnline ? '#10b981' : '#ef4444' }}>{backendOnline ? 'Online' : 'Offline'}</div>
              <div className="label">Backend connection</div>
            </div>
            <div className="stat-tile">
              <div className="value" style={{ color: '#3b82f6' }}>{securityModel ? `${securityModel.active_pillars}/${securityModel.total_pillars}` : '—'}</div>
              <div className="label">Safety gates enforced</div>
            </div>
            <div className="stat-tile">
              <div className="value" style={{ color: attChain?.overall_valid ? '#10b981' : '#9ca3af' }}>{attChain ? (attChain.overall_valid ? 'Valid' : 'Broken') : '—'}</div>
              <div className="label">Attestation chain</div>
            </div>
            <div className="stat-tile">
              <div className="value">{auditTrail.length}</div>
              <div className="label">Audit log entries</div>
            </div>
          </div>
        </div>
      )}

      {/* ================= CONFIDENTIAL SANDBOX ================= */}
      {activeTab === 'sandbox' && (
        <div style={{ padding: '1.5rem 2rem', maxWidth: '1000px', margin: '0 auto', width: '100%' }}>
          <div style={{ marginBottom: '1rem' }}>
            <h3 style={{ fontSize: '1.3rem', fontWeight: 700 }}>🔒 Confidential Sandbox</h3>
            <p style={{ color: '#9ca3af', fontSize: '0.9rem', marginTop: '0.25rem' }}>
              A private space to use AI where your data stays protected. Default modes never leave the boundary;
              "Open" lets you choose a cloud model with strong privacy controls.
            </p>
          </div>
          {sandboxPanel}
        </div>
      )}

      {/* ================= LIVE INCIDENT DEMO ================= */}
      {activeTab === 'incident' && (
        <div style={{ flex: 1 }}>
          <div className="cta-banner">
            <div>
              <div style={{ fontSize: '1.1rem', fontWeight: 700 }}>🚨 Incident response demo</div>
              <div style={{ fontSize: '0.85rem', color: '#9ca3af' }}>
                Click to simulate a breach. Then watch the agents work and approve/deny the proposed fix on the right.
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '1.25rem', flexWrap: 'wrap' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.85rem', color: '#9ca3af' }}>
                <input type="checkbox" checked={simulateSloFail} onChange={(e) => setSimulateSloFail(e.target.checked)} style={{ accentColor: '#ef4444' }} />
                Force the fix to fail (see rollback)
              </label>
              <button className="btn btn-primary" onClick={handleTriggerIncident}
                disabled={incidentActive || !backendOnline || simulationStatus === "AwaitingConsent" || simulationStatus === "Executing"}>
                <Activity size={18} /> Simulate Security Breach Alert
              </button>
            </div>
          </div>

          <div className="dashboard-grid" style={{ flex: 1 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
              {topologyPanel}
              {timelinePanel}
              {executionPanel}
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
              {governancePanel}
              {slackPanel}
            </div>
          </div>
        </div>
      )}

      {/* ================= DATA INGESTION ================= */}
      {activeTab === 'ingestion' && (
        <div style={{ padding: '1.5rem 2rem', maxWidth: '1080px', margin: '0 auto', width: '100%', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div>
            <h3 style={{ fontSize: '1.25rem', fontWeight: 700 }}>Upload Data Through Browser</h3>
            <p style={{ color: '#9ca3af', fontSize: '0.9rem', marginTop: '0.2rem' }}>
              Add or replace data-plane JSON and OKF Markdown directly from your browser. AEGIS validates files before accepting them and refreshes the knowledge index.
            </p>
          </div>
          {ingestionPanel}
          {okfPanel}
        </div>
      )}

      {/* ================= SECURITY & AUDIT ================= */}
      {activeTab === 'audit' && (
        <div className="dashboard-grid" style={{ flex: 1, gridTemplateColumns: '1fr 1fr' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {securityPanel}
            {okfPanel}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {auditPanel}
          </div>
        </div>
      )}

    </div>
  );
}
