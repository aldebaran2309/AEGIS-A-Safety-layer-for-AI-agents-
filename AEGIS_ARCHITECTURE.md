# AEGIS: Autonomous Agent Security Fabric

## 1) Architecture Diagram

Use this source directly: `AEGIS_architecture_diagram.mmd`

```mermaid
flowchart LR
  subgraph SIGNAL["Signal Plane"]
    MET["Infra Metrics<br/>Prometheus, CloudWatch"]
    LOG["Logs and Traces<br/>OpenTelemetry, ELK"]
    EVT["Tickets and Alerts<br/>ServiceNow, PagerDuty"]
  end

  subgraph AGENTS["Multi-Agent Operations Plane"]
    OBS["Observer Agent<br/>Detect and classify"]
    DIA["Diagnostician Agent<br/>Root cause analysis"]
    STR["Strategist Agent<br/>Generate remediations"]
    REM["Remediator Agent<br/>Execute approved actions"]
    COM["Communicator Agent<br/>Human updates and closure"]
    BUS["A2A + MCP Message Bus"]
  end

  subgraph GOV["Governance and Authorization Plane (AEGIS Core)"]
    PEP["Policy Enforcement Point"]
    PDP["Policy Decision Agent<br/>PERMIT / DENY / CONSENT_NEEDED"]
    BRG["Blast Radius Guard"]
    RSK["Risk Engine"]
    CSG["Consent Gateway<br/>CAB / SRE Approval"]
    CRD["JIT Credential Broker"]
    AUD["Immutable Audit Trail"]
    PST["Policy Store (OPA/Cedar)"]
  end

  subgraph EXEC["Execution Plane"]
    ORC["Workflow Orchestrator<br/>Temporal or Argo"]
    ADP["Action Adapters<br/>Kubernetes, Terraform, Ansible, SQL, Cloud APIs"]
    VRF["Verifier<br/>SLO and health checks"]
    RBK["Rollback Engine"]
  end

  subgraph DATA["Data and Knowledge Plane"]
    CMDB["CMDB and Service Topology"]
    KB["Runbooks and SOPs"]
    HIS["Incident History and Known Errors"]
  end

  subgraph HUMAN["Human Control Plane"]
    NOC["NOC/SRE Console"]
    CAB["Change Manager / Approver"]
    CHAT["Slack/Teams/Email"]
  end

  MET --> OBS
  LOG --> OBS
  EVT --> OBS

  OBS --> BUS
  BUS --> DIA
  DIA --> BUS
  BUS --> STR
  STR --> PEP

  PEP --> PDP
  PEP --> BRG
  PEP --> RSK
  PDP --> PST
  BRG --> CMDB
  DIA --> KB
  DIA --> HIS

  PDP -->|DENY| COM
  PEP -->|CONSENT_NEEDED| CSG
  CSG --> NOC
  CSG --> CAB
  CAB -->|Approved| PEP
  CAB -->|Rejected| COM

  PEP -->|PERMIT| CRD
  CRD --> ORC
  ORC --> ADP
  ADP --> REM
  REM --> VRF
  VRF -->|Fail| RBK
  RBK --> COM
  VRF -->|Pass| COM
  COM --> CHAT

  OBS --> AUD
  DIA --> AUD
  STR --> AUD
  PEP --> AUD
  ORC --> AUD
  REM --> AUD
  COM --> AUD
```

## 2) Security Incident Flowchart (Winning Demo Path)

Use this source directly: `AEGIS_flowchart.mmd`

```mermaid
flowchart TD
  A["SEV-1 Trigger: Suspicious privileged token usage in production"] --> B["Observer Agent detects threat signal and opens security incident"]
  B --> C["Diagnostician Agent finds root cause: compromised workload identity and privilege escalation path"]
  C --> D["Strategist Agent proposes Action A: disable core identity provider / destructive revoke-all"]
  D --> E["Governance Check #1 (Policy + Risk + Blast Radius)"]
  E --> F{"Decision"}
  F -->|DENY| G["Block Action A: unsafe blast radius and policy violation"]
  G --> H["Strategist proposes Action B: identity quarantine + session revoke + scoped deny policy"]
  H --> I["Governance Check #2"]
  I --> J{"Decision"}
  J -->|CONSENT_NEEDED| K["Request human approval in SRE/CAB console"]
  K --> L{"Approved?"}
  L -->|No| M["Escalate and keep system in protected state"]
  L -->|Yes| N["Remediator executes via orchestrator using JIT credentials"]
  J -->|PERMIT| N
  N --> O["Verifier validates security outcome: compromised access blocked, healthy services unaffected"]
  O --> P{"Validation pass?"}
  P -->|No| Q["Rollback engine executes compensating action"]
  P -->|Yes| R["Communicator publishes status, timeline, and closure"]
  Q --> R
  R --> S["Immutable audit trail finalized for compliance and forensics"]
```

## 3) Cross-Functional Recheck

1. Product Manager check: clear security value narrative, measurable outcomes (unsafe containment blocked, safe containment approved), and approval UX included.
2. Security Engineer check: integrations cover SIEM/EDR/IAM signals, evidence links, and incident closure loop.
3. Platform/DevOps check: orchestrated execution, rollback path, JIT credentials, policy-as-code, and CI-ready adapter pattern.
4. Technical Lead check: separation of concerns is clean (agentic plane, governance plane, execution plane, data plane).
5. Software Developer Lead check: deterministic decision contract (`PERMIT`, `DENY`, `CONSENT_NEEDED`) and auditable event model.
6. Senior Manager check: risk reduction, compliance evidence, and scalable enterprise operating model.

Status: approved for security-fabric baseline (works for ITOps and non-ITOps agent workloads).

## 4) How To Build This Project (Hackathon to MVP)

### Phase 1 - Governance plane first (must be real)
1. Build `Policy Decision Service` with OPA/Cedar-backed rules.
2. Build `Policy Enforcement Point` API that every remediation call must pass through.
3. Add `Blast Radius Guard` that scores impact by service criticality, environment, and reversibility.
4. Add append-only `Audit Writer` for all decisions and actions.

### Phase 2 - Agent scaffolding (can be simulated)
1. Observer: consume alerts from SIEM/CloudTrail/Defender/SCC/EDR webhooks.
2. Diagnostician: map threat signal to probable RCA using OKF patterns and incident history.
3. Strategist: generate 2-3 containment/remediation actions with risk metadata.
4. Remediator: execute only governance-approved actions via cloud/security adapters.
5. Communicator: post updates to SOC channels and case management ticket.

### Phase 3 - End-to-end demo path
1. Inject SEV-1 event (`suspicious_token_use=true`).
2. Propose unsafe action, show `DENY` with reason codes.
3. Propose safe action, show `CONSENT_NEEDED`.
4. Human approves, execute containment, verify, close incident.
5. Show immutable audit log timeline.

## 5) Things Required To Build AEGIS

### Team
1. 1 Tech Lead / Architect
2. 1 DevOps + Platform Engineer
3. 1 Backend Engineer (policy/orchestrator)
4. 1 AI/Agent Engineer
5. 1 Product + Demo owner

### Core tech stack
1. Language/runtime: Python or TypeScript (FastAPI/NestJS).
2. Agent framework: LangGraph/AutoGen/CrewAI (any one, keep simple).
3. Messaging: NATS/Kafka/RabbitMQ (or Redis streams for hackathon).
4. Workflow engine: Temporal or Argo Workflows.
5. Policy engine: OPA (Rego) or Cedar.
6. Secrets/JIT creds: Vault + short-lived tokens.
7. Data: Postgres (incidents), object storage WORM/audit log.
8. Integrations: SIEM, EDR, IAM, ServiceNow/Jira, Slack/Teams, AWS, Azure, Google Cloud, Salesforce, Kubernetes, and custom clouds via generic adapter mode.

### Governance rule inputs
1. Environment: dev/stage/prod.
2. Action type: read/write/delete/restart/scale/network/db change.
3. Reversibility: reversible or irreversible.
4. Blast radius score: service count and business criticality.
5. Compliance tags: PII/retention/SOX/GDPR/internal policy.
6. Maintenance window and freeze periods.

### Minimum API contracts
1. `POST /governance/evaluate-action` -> returns `decision`, `reason_codes`, `required_approver_role`, `ttl`.
2. `POST /governance/record-consent` -> links human approval to action hash.
3. `POST /execution/run` -> only accepted with governance token.
4. `POST /audit/append` -> immutable append endpoint.

### Security fabric API contracts (cross-cloud / any-agent)
1. `POST /api/security/intents/evaluate` -> cloud-agnostic policy decision for any agent action intent.
2. `POST /api/security/intents/consent` -> incident-scoped CAB/SRE approval (one-time, non-replayable).
3. `POST /api/security/intents/execute` -> JIT-token-gated execution path for AWS/Azure/GCP/Kubernetes/on-prem adapters.
4. `GET /api/okf/policy/context` -> trusted/signed OKF policy status used by runtime decisions.
5. `GET /api/security-agent/providers` -> canonical provider catalog + alias map (AWS/Azure/GCP/Salesforce/Kubernetes/on-prem/generic).

### Non-functional requirements
1. Decision latency under 300 ms for policy checks.
2. 100% action traceability (who, what, why, when).
3. High availability for governance components.
4. Default-deny on policy engine failure.
5. Idempotent remediator actions and guaranteed rollback path.

## 6) Suggested Repo Layout

```text
/aegis
  /agents
    observer/
    diagnostician/
    strategist/
    remediator/
    communicator/
  /governance
    policy-engine/
    policy-enforcement/
    blast-radius/
    consent-gateway/
  /execution
    orchestrator/
    adapters/
    verifier/
    rollback/
  /shared
    contracts/
    audit/
    auth/
  /demo
    scenarios/
```

## 7) Judge-Ready One-Liner

"AEGIS is a universal agent security fabric where any service or AI agent can execute in production only through a signed OKF-driven governance plane that enforces PERMIT/DENY/CONSENT, one-time incident-scoped approvals, and immutable audit evidence."
