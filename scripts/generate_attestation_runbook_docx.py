from __future__ import annotations

from datetime import datetime
from pathlib import Path

from docx import Document
from docx.enum.text import WD_PARAGRAPH_ALIGNMENT
from docx.oxml.ns import qn
from docx.shared import Inches, Pt


ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "docs"
OUT_PATH = OUT_DIR / "AEGIS_CPU_GPU_Attestation_Runbook.docx"


def set_page_layout(doc: Document) -> None:
    section = doc.sections[0]
    section.top_margin = Inches(1.0)
    section.bottom_margin = Inches(1.0)
    section.left_margin = Inches(1.0)
    section.right_margin = Inches(1.0)


def set_default_font(doc: Document) -> None:
    style = doc.styles["Normal"]
    style.font.name = "Calibri"
    style.font.size = Pt(11)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")


def add_title(doc: Document) -> None:
    title = doc.add_paragraph()
    title.alignment = WD_PARAGRAPH_ALIGNMENT.CENTER
    run = title.add_run("AEGIS CPU + GPU Attestation Layer")
    run.bold = True
    run.font.size = Pt(24)

    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_PARAGRAPH_ALIGNMENT.CENTER
    run = subtitle.add_run("Implementation, Operations, and Validation Runbook")
    run.italic = True
    run.font.size = Pt(12)

    stamp = doc.add_paragraph()
    stamp.alignment = WD_PARAGRAPH_ALIGNMENT.CENTER
    run = stamp.add_run(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    run.font.size = Pt(10)
    doc.add_paragraph()


def add_heading(doc: Document, text: str) -> None:
    doc.add_heading(text, level=1)


def add_bullet(doc: Document, text: str) -> None:
    doc.add_paragraph(text, style="List Bullet")


def add_number(doc: Document, text: str) -> None:
    doc.add_paragraph(text, style="List Number")


def add_env_table(doc: Document) -> None:
    rows = [
        ("AEGIS_TEE_ENFORCED", "true", "Makes TEE mandatory in runtime."),
        ("AEGIS_TEE_FAIL_CLOSED", "true", "Blocks startup on TEE control failures."),
        ("AEGIS_TEE_ATTESTATION_REQUIRED", "true", "Requires attestation validation."),
        (
            "AEGIS_TEE_REQUIRE_SIGNED_ATTESTATION",
            "true",
            "Enforces signed attestation document verification.",
        ),
        ("AEGIS_TEE_PROVIDER", "sev-snp / tdx / azure-confidential", "TEE provider."),
        ("AEGIS_TEE_ATTESTATION_DOC", "path to cpu_attestation.json", "CPU evidence."),
        (
            "AEGIS_TEE_GPU_ATTESTATION_DOCS",
            "comma-separated GPU attestation JSON paths",
            "Supports discrete + integrated GPU evidence.",
        ),
        ("AEGIS_TEE_REQUIRE_GPU_ATTESTATION", "true", "Requires GPU attestation."),
        ("AEGIS_TEE_GPU_VERIFICATION_MODE", "all", "All GPU docs must validate."),
        (
            "AEGIS_TEE_REFERENCE_MEASUREMENTS",
            "path to reference_measurements.json",
            "Known-good reference measurements.",
        ),
        (
            "AEGIS_TEE_KEY_RELEASE_PROVIDER",
            "aws_kms / azure_kv / gcp_kms / broker",
            "Releases keys only after valid attestation.",
        ),
        (
            "AEGIS_TEE_KEY_RELEASE_REQUIRE_ATTESTATION",
            "true",
            "Prevents key release when attestation is invalid.",
        ),
        (
            "AEGIS_AUDIT_FIELD_ENCRYPTION_ENABLED",
            "true",
            "Encrypts sensitive audit fields at rest.",
        ),
    ]

    table = doc.add_table(rows=1, cols=3)
    table.style = "Table Grid"
    hdr = table.rows[0].cells
    hdr[0].text = "Variable"
    hdr[1].text = "Recommended Value"
    hdr[2].text = "Purpose"

    for var, value, purpose in rows:
        cells = table.add_row().cells
        cells[0].text = var
        cells[1].text = value
        cells[2].text = purpose


def add_code_block(doc: Document, code: str) -> None:
    para = doc.add_paragraph()
    run = para.add_run(code)
    run.font.name = "Courier New"
    run.font.size = Pt(9)
    para_format = para.paragraph_format
    para_format.left_indent = Inches(0.2)
    para_format.space_before = Pt(4)
    para_format.space_after = Pt(6)


def build_doc() -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    doc = Document()
    set_page_layout(doc)
    set_default_font(doc)
    add_title(doc)

    add_heading(doc, "1. What This Layer Does")
    doc.add_paragraph(
        "This layer makes AEGIS execute security-sensitive operations only after "
        "hardware-backed trust checks pass. It validates CPU and GPU attestation "
        "evidence, compares runtime measurements against known-good references, and "
        "permits decryption key release only when all required checks pass."
    )

    add_heading(doc, "2. Core Security Controls")
    add_bullet(doc, "CPU attestation verification with nonce, signature, and measurement checks.")
    add_bullet(doc, "GPU attestation verification for confidential inference nodes.")
    add_bullet(doc, "Strict fail-closed startup if trust chain is invalid.")
    add_bullet(doc, "Policy-bound key release through KMS/HSM adapters.")
    add_bullet(doc, "Encrypted audit trail with tamper detection.")
    add_bullet(doc, "Drift detection via expected measurement comparison.")

    add_heading(doc, "3. Required Environment Variables")
    doc.add_paragraph(
        "Set the following in production environments. Keep secrets in Vault/KMS-backed "
        "secret stores (not committed files)."
    )
    add_env_table(doc)

    add_heading(doc, "4. Local Strict Test Setup (PowerShell)")
    add_number(doc, "Activate backend virtual environment.")
    add_number(doc, "Generate fresh attestation bundle.")
    add_number(doc, "Set strict production-like environment variables.")
    add_number(doc, "Start backend and verify health + attestation endpoints.")
    add_code_block(
        doc,
        ".\\backend\\.venv\\Scripts\\python.exe .\\backend\\tools\\make_attestation.py .\\backend\\attest_out\n"
        ".\\scripts\\Set-AegisProdTestEnv.ps1\n"
        "cd .\\backend\n"
        ".\\.venv\\Scripts\\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8002",
    )

    add_heading(doc, "5. Validation Endpoints")
    add_bullet(doc, "GET /api/status  -> backend + governance status")
    add_bullet(doc, "GET /api/tee/health  -> trusted execution summary")
    add_bullet(doc, "GET /api/tee/attestation-chain  -> CPU/GPU chain validation details")
    add_bullet(doc, "GET /api/audit/verify  -> immutable audit chain verification")
    add_bullet(doc, "GET /api/okf/validate  -> OKF signature and trust checks")

    add_heading(doc, "6. Common Failure Modes and Fixes")
    add_bullet(doc, "ATTESTATION_NONCE_REPLAY_DETECTED: regenerate attestation bundle or disable one-time nonce in local test mode.")
    add_bullet(doc, "KEY_RELEASE_UNAVAILABLE: key release provider denied because attestation was invalid or missing.")
    add_bullet(doc, "Audit encryption key decode errors: regenerate a valid base64url 32-byte key.")
    add_bullet(doc, "Port already in use (8002): stop old process or start backend on another port.")

    add_heading(doc, "7. Production Hardening Checklist")
    add_bullet(doc, "Disable dev login and require OIDC/SSO.")
    add_bullet(doc, "Use private networking and deny-by-default egress.")
    add_bullet(doc, "Use per-tenant credentials and scoped execution roles.")
    add_bullet(doc, "Pin trusted root cert fingerprints for attestation verification.")
    add_bullet(doc, "Rotate signing keys and encryption keys on schedule.")
    add_bullet(doc, "Enable alerting for attestation drift and audit tamper events.")

    add_heading(doc, "8. Operational Flow")
    add_number(doc, "Agent proposes action with execution intent.")
    add_number(doc, "Governance evaluates risk + policy constraints.")
    add_number(doc, "TEE layer validates CPU/GPU attestation chain.")
    add_number(doc, "Key release is approved only when attestation is valid.")
    add_number(doc, "Remediation executes and writes encrypted audit events.")
    add_number(doc, "Verifier confirms outcome and closes incident.")

    doc.save(OUT_PATH)
    return OUT_PATH


if __name__ == "__main__":
    out = build_doc()
    print(str(out))
