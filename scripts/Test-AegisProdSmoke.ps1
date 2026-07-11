param(
  [string]$BaseUrl = "http://127.0.0.1:8002",
  [string]$ApiKey = "aegis_sk_prod_test_1"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$pass = 0
$fail = 0

function Check([string]$Name, [bool]$Ok, [string]$Detail = "") {
  if ($Ok) {
    $script:pass++
    Write-Host ("[PASS] {0}" -f $Name) -ForegroundColor Green
  } else {
    $script:fail++
    Write-Host ("[FAIL] {0} {1}" -f $Name, $Detail) -ForegroundColor Red
  }
}

function Get-Value($Obj, [string[]]$Path, $Default = $null) {
  $cur = $Obj
  foreach ($key in $Path) {
    if ($null -eq $cur) { return $Default }
    $prop = $cur.PSObject.Properties[$key]
    if (-not $prop) { return $Default }
    $cur = $prop.Value
  }
  if ($null -eq $cur) { return $Default }
  return $cur
}

function Invoke-Json([string]$Method, [string]$Path, [hashtable]$Headers = @{}, $Body = $null) {
  $uri = "$BaseUrl$Path"
  try {
    if ($null -eq $Body) {
      $resp = Invoke-WebRequest -Method $Method -Uri $uri -Headers $Headers -UseBasicParsing
    } else {
      $json = $Body | ConvertTo-Json -Depth 20
      $resp = Invoke-WebRequest -Method $Method -Uri $uri -Headers $Headers -ContentType "application/json" -Body $json -UseBasicParsing
    }
    $obj = $null
    if ($resp.Content) {
      $obj = $resp.Content | ConvertFrom-Json
    }
    return @{ Status = [int]$resp.StatusCode; Body = $obj }
  } catch {
    if ($_.Exception.Response) {
      $status = [int]$_.Exception.Response.StatusCode
      try {
        $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
        $raw = $reader.ReadToEnd()
        $obj = $null
        if ($raw) { $obj = $raw | ConvertFrom-Json }
        return @{ Status = $status; Body = $obj }
      } catch {
        return @{ Status = $status; Body = $null }
      }
    }
    return @{ Status = 0; Body = @{ error = $_.Exception.Message } }
  }
}

Write-Host ("AEGIS production smoke test -> {0}" -f $BaseUrl) -ForegroundColor Cyan
$auth = @{ "X-API-Key" = $ApiKey }

$h = Invoke-Json -Method "GET" -Path "/api/health"
$healthStatus = [string](Get-Value $h.Body @("status") "")
$healthEnforced = [bool](Get-Value $h.Body @("trusted_execution", "enforced") $false)
Check "backend health endpoint reachable" ($h.Status -eq 200) ("status={0}" -f $h.Status)
Check "backend status is healthy" ($healthStatus -eq "healthy") ("status={0}" -f $healthStatus)
Check "trusted execution enforced" $healthEnforced ""

$w = Invoke-Json -Method "GET" -Path "/api/control/whoami" -Headers $auth
$whoRole = [string](Get-Value $w.Body @("role") "")
Check "API key authenticates" ($w.Status -eq 200) ("status={0}" -f $w.Status)
Check "API key role is CAB_or_SRE_Lead" ($whoRole -eq "CAB_or_SRE_Lead") ("role={0}" -f $whoRole)

$tee = Invoke-Json -Method "GET" -Path "/api/security-agent/tee/health" -Headers $auth
$thAttestationValid = [bool](Get-Value $tee.Body @("trusted_execution", "attestation_valid") $false)
$thSealReady = [bool](Get-Value $tee.Body @("trusted_execution", "seal_ready") $false)
$thKeyReleaseProvider = [string](Get-Value $tee.Body @("trusted_execution", "key_release_provider") "")
$thExecFreshRequired = [bool](Get-Value $tee.Body @("trusted_execution", "execution_attestation_fresh_required") $false)
$thExecFresh = [bool](Get-Value $tee.Body @("trusted_execution", "execution_attestation_fresh") $false)
$thExecFreshReason = [string](Get-Value $tee.Body @("trusted_execution", "execution_attestation_reason") "")
Check "TEE health endpoint reachable" ($tee.Status -eq 200) ("status={0}" -f $tee.Status)
Check "TEE attestation valid" $thAttestationValid ""
Check "TEE sealing key ready" $thSealReady ""
Check "TEE key release is not local_env" ($thKeyReleaseProvider -ne "local_env") ("provider={0}" -f $thKeyReleaseProvider)
Check "execution freshness gate enabled" $thExecFreshRequired ""
Check "execution attestation fresh" $thExecFresh ("reason={0}" -f $thExecFreshReason)

$chain = Invoke-Json -Method "GET" -Path "/api/security-agent/tee/attestation/chain" -Headers $auth
$chainOverall = [bool](Get-Value $chain.Body @("attestation_chain", "overall_valid") $false)
$chainRefRequired = [bool](Get-Value $chain.Body @("attestation_chain", "reference_required") $false)
$chainRefConfigured = [bool](Get-Value $chain.Body @("attestation_chain", "reference_configured") $false)
$chainRefFresh = [bool](Get-Value $chain.Body @("attestation_chain", "reference_fresh") $false)
$chainLayers = Get-Value $chain.Body @("attestation_chain", "layers") @()
$softwareLayer = $null
$gpuLayer = $null
if ($chainLayers) {
  $softwareLayer = $chainLayers | Where-Object { $_.layer -eq "software_attestation" } | Select-Object -First 1
  $gpuLayer = $chainLayers | Where-Object { $_.layer -eq "gpu_tee_attestation" } | Select-Object -First 1
}
Check "attestation chain endpoint reachable" ($chain.Status -eq 200) ("status={0}" -f $chain.Status)
Check "attestation chain overall valid" $chainOverall ""
Check "reference registry required" $chainRefRequired ""
Check "reference registry configured" $chainRefConfigured ""
Check "reference registry fresh" $chainRefFresh ""
if ($softwareLayer) {
  Check "software attestation layer valid" ([bool]$softwareLayer.ok) ""
}
if ($gpuLayer -and [bool]$gpuLayer.required) {
  Check "gpu attestation layer valid" ([bool]$gpuLayer.ok) ""
}

$audit = Invoke-Json -Method "GET" -Path "/api/audit/verify" -Headers $auth
$auditChain = [bool](Get-Value $audit.Body @("chain_valid") $false)
$auditAnchors = [bool](Get-Value $audit.Body @("anchors_valid") $false)
Check "audit verify endpoint reachable" ($audit.Status -eq 200) ("status={0}" -f $audit.Status)
Check "audit chain valid" $auditChain ""
Check "audit anchors valid" $auditAnchors ""

$computeBody = @{
  mode = "compute"
  prompt = "(1200*0.15)+340/8"
  environment = "production"
}
$cmp = Invoke-Json -Method "POST" -Path "/api/security-agent/tee/session/compute" -Headers $auth -Body $computeBody
$computeOutput = [string](Get-Value $cmp.Body @("output") "")
Check "confidential compute endpoint reachable" ($cmp.Status -eq 200) ("status={0}" -f $cmp.Status)
Check "compute output is 222.5" ($computeOutput -eq "222.5") ("output={0}" -f $computeOutput)

$intentBody = @{
  incident_id = "INC-PROD-SMOKE"
  action_id = "smoke-scale-1"
  action_name = "Scale safe worker"
  action_type = "scale"
  commands = @("kubectl scale deployment payment-worker --replicas=2")
  environment = "production"
  target_service = "payment-worker"
  reversibility = "reversible"
  provider = "kubernetes"
}
$ev = Invoke-Json -Method "POST" -Path "/api/security-agent/intents/evaluate" -Headers $auth -Body $intentBody
$decision = [string](Get-Value $ev.Body @("decision") "")
Check "intent evaluation endpoint reachable" ($ev.Status -eq 200) ("status={0}" -f $ev.Status)
Check "intent decision returned" (($decision -in @("PERMIT", "CONSENT_NEEDED", "DENY"))) ("decision={0}" -f $decision)

Write-Host ""
Write-Host ("RESULT: {0} passed, {1} failed" -f $pass, $fail) -ForegroundColor Cyan
if ($fail -gt 0) {
  exit 1
}
exit 0
