param(
  [string]$RepoRoot = "",
  [string]$BrokerUrl = "http://127.0.0.1:8787/release",
  [string]$ApiKey = "aegis_sk_prod_test_1",
  [switch]$SkipOkfSign,
  [switch]$SkipAttestationRefresh
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function New-B64Url([int]$Bytes) {
  $buffer = New-Object byte[] $Bytes
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $rng.GetBytes($buffer)
  } finally {
    $rng.Dispose()
  }
  # Keep "=" padding so strict decoders (and external brokers) accept the value.
  return [Convert]::ToBase64String($buffer).Replace('+', '-').Replace('/', '_')
}

function Set-EnvValue([string]$Name, [string]$Value) {
  [Environment]::SetEnvironmentVariable($Name, $Value, "Process")
  Write-Host ("set {0}" -f $Name) -ForegroundColor DarkGray
}

if (-not $RepoRoot) {
  $RepoRoot = Split-Path -Parent $PSScriptRoot
}

$pythonPath = Join-Path $RepoRoot "backend\.venv\Scripts\python.exe"
$makeAttestationScript = Join-Path $RepoRoot "backend\tools\make_attestation.py"
$attestOut = Join-Path $RepoRoot "backend\attest_out"

if (-not $SkipAttestationRefresh) {
  if ((Test-Path $pythonPath) -and (Test-Path $makeAttestationScript)) {
    Write-Host "Refreshing attestation bundle..." -ForegroundColor Cyan
    & $pythonPath $makeAttestationScript $attestOut
  } else {
    Write-Warning "Skipped attestation refresh because python/make_attestation.py was not found."
  }
}

$cpuAtt = Join-Path $RepoRoot "backend\attest_out\cpu_attestation.json"
$gpuAtt = Join-Path $RepoRoot "backend\attest_out\gpu_attestation.json"
$gpuAttIntegrated = Join-Path $RepoRoot "backend\attest_out\gpu_attestation_integrated.json"
$refAtt = Join-Path $RepoRoot "backend\attest_out\reference_measurements.json"

foreach ($path in @($cpuAtt, $gpuAtt, $refAtt)) {
  if (-not (Test-Path $path)) {
    throw "Missing attestation file: $path"
  }
}
$gpuDocs = @($gpuAtt)
if (Test-Path $gpuAttIntegrated) {
  $gpuDocs += $gpuAttIntegrated
}
$gpuDocsCsv = ($gpuDocs -join ",")
$gpuMode = if ($gpuDocs.Count -gt 1) { "all" } else { "any" }

$cpuDoc = Get-Content -Raw -Path $cpuAtt | ConvertFrom-Json
$provider = [string]$cpuDoc.provider
$measurement = [string]$cpuDoc.claims.measurement
$signer = [string]$cpuDoc.signer

$brokerHost = ([Uri]$BrokerUrl).Host
$allowedHosts = @("127.0.0.1", "localhost", $brokerHost) | Select-Object -Unique
$allowedHostsCsv = ($allowedHosts -join ",")

Set-EnvValue "AEGIS_ENV" "production"
Set-EnvValue "AEGIS_JWT_SECRET" (New-B64Url 64)
Set-EnvValue "AEGIS_JIT_SECRET" (New-B64Url 64)
Set-EnvValue "AEGIS_AUDIT_FIELD_ENCRYPTION_KEY_B64" (New-B64Url 32)

Set-EnvValue "AEGIS_ENABLE_DEV_LOGIN" "false"
Set-EnvValue "AEGIS_ALLOWED_ORIGINS" "http://127.0.0.1:5173,https://console.yourdomain.com"
Set-EnvValue "AEGIS_API_KEYS" ('[{"key":"' + $ApiKey + '","tenant_id":"default","role":"CAB_or_SRE_Lead","sub":"ops-admin"}]')

Set-EnvValue "AEGIS_TEE_ENFORCED" "true"
Set-EnvValue "AEGIS_TEE_FAIL_CLOSED" "true"
Set-EnvValue "AEGIS_TEE_ATTESTATION_REQUIRED" "true"
Set-EnvValue "AEGIS_TEE_REQUIRE_SIGNED_ATTESTATION" "true"
Set-EnvValue "AEGIS_TEE_PROVIDER" $provider
Set-EnvValue "AEGIS_TEE_ATTESTATION_DOC" $cpuAtt
Set-EnvValue "AEGIS_TEE_EXPECTED_MEASUREMENTS" $measurement
Set-EnvValue "AEGIS_TEE_EXPECTED_SIGNERS" $signer
Set-EnvValue "AEGIS_TEE_REVOKED_SIGNERS" ""
Set-EnvValue "AEGIS_TEE_TRUSTED_ROOT_CERT_SHA256" ""
Set-EnvValue "AEGIS_TEE_REQUIRE_CERT_CHAIN_CA" "true"
Set-EnvValue "AEGIS_TEE_REQUIRE_SELF_SIGNED_ROOT" "true"
Set-EnvValue "AEGIS_TEE_REQUIRE_SIGNED_CLAIM_BINDING" "true"
Set-EnvValue "AEGIS_TEE_ATTESTATION_MAX_FUTURE_SKEW_SECONDS" "60"
Set-EnvValue "AEGIS_TEE_PROVIDER_EVIDENCE_STRICT" "true"
Set-EnvValue "AEGIS_TEE_SOFTWARE_ATTESTATION_REQUIRED" "true"
Set-EnvValue "AEGIS_TEE_SOFTWARE_ATTESTATION_GATE_REQUIRED" "true"
Set-EnvValue "AEGIS_TEE_REQUIRE_OCSP_STAPLE" "false"
Set-EnvValue "AEGIS_TEE_REFERENCE_MEASUREMENTS" $refAtt
Set-EnvValue "AEGIS_TEE_REQUIRE_REFERENCE_MEASUREMENTS" "true"
Set-EnvValue "AEGIS_TEE_FAIL_ON_STALE_REFERENCE" "true"
Set-EnvValue "AEGIS_TEE_ATTESTATION_MAX_AGE_SECONDS" "86400"
# Local production-style test uses static file-based attestation docs. Allow repeated
# verification for health polling and restarts without triggering nonce replay.
Set-EnvValue "AEGIS_TEE_NONCE_ONE_TIME" "false"
Set-EnvValue "AEGIS_TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION" "true"
Set-EnvValue "AEGIS_TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS" "180"

Set-EnvValue "AEGIS_TEE_REQUIRE_GPU_ATTESTATION" "true"
Set-EnvValue "AEGIS_TEE_GPU_ATTESTATION_DOC" $gpuAtt
Set-EnvValue "AEGIS_TEE_GPU_ATTESTATION_DOCS" $gpuDocsCsv
Set-EnvValue "AEGIS_TEE_GPU_VERIFICATION_MODE" $gpuMode

Set-EnvValue "AEGIS_TEE_KEY_RELEASE_PROVIDER" "aws_kms"
Set-EnvValue "AEGIS_TEE_KEY_BROKER_URL" $BrokerUrl
Set-EnvValue "AEGIS_TEE_KEY_RELEASE_REQUIRE_ATTESTATION" "true"
Set-EnvValue "AEGIS_TEE_KEY_BROKER_REQUIRE_TOKEN" "true"
Set-EnvValue "AEGIS_TEE_KEY_BROKER_TOKEN_AUDIENCE" "aegis-tee-key-release"
Set-EnvValue "AEGIS_TEE_KEY_BROKER_EXPECT_NONCE_ECHO" "true"
Set-EnvValue "AEGIS_TEE_KEY_BROKER_MTLS_ENABLED" "false"

Set-EnvValue "AEGIS_TEE_EGRESS_DENY_BY_DEFAULT" "true"
Set-EnvValue "AEGIS_TEE_EGRESS_ALLOWED_HOSTS" $allowedHostsCsv
Set-EnvValue "AEGIS_TEE_EGRESS_ALLOWED_SCHEMES" "https,http"
Set-EnvValue "AEGIS_TEE_OPEN_MODE_ENABLED" "true"
Set-EnvValue "AEGIS_TEE_OPEN_DEFAULT_PROVIDER" "local"
Set-EnvValue "AEGIS_TEE_NO_EXTERNAL_DATA_EGRESS" "true"
Set-EnvValue "AEGIS_TEE_OPEN_ALLOW_EXTERNAL" "false"
Set-EnvValue "AEGIS_TEE_ALLOW_EXTERNAL_LLM" "false"

Set-EnvValue "AEGIS_RAG_PROVIDER" "local_tee"
Set-EnvValue "AEGIS_LOCAL_TEE_MODEL_ENDPOINT" "http://127.0.0.1:11434/api/generate"
Set-EnvValue "AEGIS_LOCAL_TEE_MODEL_NAME" "llama3.1"
Set-EnvValue "AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENABLED" "true"
Set-EnvValue "AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENDPOINT" "http://127.0.0.1:8891/infer"
Set-EnvValue "AEGIS_TEE_CONFIDENTIAL_INFERENCE_REQUIRE_ATTESTATION" "true"

Set-EnvValue "AEGIS_AUDIT_ANCHOR_ENABLED" "true"
Set-EnvValue "AEGIS_FAIL_CLOSED_ON_AUDIT_TAMPER" "true"
Set-EnvValue "AEGIS_AUDIT_FIELD_ENCRYPTION_ENABLED" "true"
Set-EnvValue "AEGIS_OKF_REQUIRE_SIGNATURES" "true"
Set-EnvValue "AEGIS_OKF_SIGNER" "ops-admin"
$okfSigningSecret = New-B64Url 64
Set-EnvValue "AEGIS_OKF_DEFAULT_SIGNING_SECRET" $okfSigningSecret
Set-EnvValue "AEGIS_OKF_SIGNING_KEYS" ('{"aegis-dev-key-1":"' + $okfSigningSecret + '"}')

# Keep these off for local production-like test unless you have full artifacts ready.
Set-EnvValue "AEGIS_TEE_ARTIFACT_VERIFICATION_REQUIRED" "false"
Set-EnvValue "AEGIS_TEE_HARDENING_PROFILE_REQUIRED" "false"

if (-not $SkipOkfSign) {
  $signScript = Join-Path $RepoRoot "backend\tools\sign_okf_active.py"
  if ((Test-Path $pythonPath) -and (Test-Path $signScript)) {
    Write-Host ""
    Write-Host "Signing active OKF docs for production-mode validation..." -ForegroundColor Cyan
    & $pythonPath $signScript --signer "ops-admin"
  } else {
    Write-Warning "Skipped OKF signing because python/sign script was not found."
  }
} else {
  Write-Warning (
    "SkipOkfSign was used. If the OKF signing key changed, active documents may fail signature " +
    "verification and backend startup can fail."
  )
}

Write-Host ""
Write-Host "AEGIS production-style test environment loaded (current PowerShell session)." -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "1) Start mock key broker:"
Write-Host "   .\backend\.venv\Scripts\python.exe .\backend\tools\mock_key_broker.py --port 8787 --require-token --token-secret $env:AEGIS_JIT_SECRET"
Write-Host ""
Write-Host "2) Start backend:"
Write-Host "   cd .\backend"
Write-Host "   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8002"
Write-Host ""
Write-Host "3) Run smoke test:"
Write-Host "   .\scripts\Test-AegisProdSmoke.ps1 -ApiKey $ApiKey"
Write-Host ""
Write-Host "Important: keep backend start + optional OKF signing in this same shell so signing secrets stay consistent." -ForegroundColor Yellow
