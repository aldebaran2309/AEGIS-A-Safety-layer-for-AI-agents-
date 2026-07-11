from dataclasses import dataclass
from typing import Any, Dict, List

from app.shared.config import settings
from app.shared.provider_registry import normalize_provider


@dataclass
class BoundaryEvaluation:
    decision: str
    reason_codes: List[str]
    normalized_metadata: Dict[str, Any]


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _pick(metadata: Dict[str, Any], keys: List[str], default: str = "") -> str:
    for key in keys:
        value = _as_text(metadata.get(key))
        if value:
            return value
    return default


def _normalize_metadata(provider: str, metadata: Dict[str, Any] | None) -> Dict[str, Any]:
    raw = dict(metadata or {})
    tenant_id = _pick(raw, ["tenant_id", "tenant", "tenantId"], settings.DEFAULT_TENANT_ID)
    org_id = _pick(raw, ["org_id", "organization_id", "org", "source_org"], settings.DEFAULT_ORG_ID)
    region = _pick(raw, ["region", "source_region", "data_region"], settings.DEFAULT_REGION)
    destination_org = _pick(raw, ["destination_org", "dest_org", "target_org"], org_id)
    destination_region = _pick(raw, ["destination_region", "dest_region", "target_region"], region)
    data_classification = _pick(
        raw,
        ["data_classification", "classification", "data_class"],
        "internal",
    ).lower()

    normalized = {
        **raw,
        "tenant_id": tenant_id or settings.DEFAULT_TENANT_ID,
        "org_id": org_id,
        "region": region,
        "destination_org": destination_org,
        "destination_region": destination_region,
        "data_classification": data_classification,
        "provider": normalize_provider(provider),
        "aws_account_id": _pick(raw, ["aws_account_id", "account_id", "awsAccountId"]),
        "aws_role_arn": _pick(raw, ["aws_role_arn", "role_arn", "assume_role_arn"]),
        "azure_tenant_id": _pick(raw, ["azure_tenant_id", "tenant_id_azure", "entra_tenant_id"]),
        "azure_subscription_id": _pick(
            raw,
            ["azure_subscription_id", "subscription_id", "arm_subscription_id"],
        ),
        "gcp_org_id": _pick(raw, ["gcp_org_id", "organization_id_gcp", "gcpOrganizationId"]),
        "gcp_project_id": _pick(raw, ["gcp_project_id", "project_id", "gcpProjectId"]),
        "salesforce_org_id": _pick(raw, ["salesforce_org_id", "sf_org_id", "sfdc_org_id"]),
    }
    return normalized


def _validate_allowlist(
    *,
    value: str,
    allowed: List[str],
    missing_reason: str,
    denied_reason: str,
    deny_reasons: List[str],
) -> None:
    allowed_norm = {str(v).strip().lower() for v in allowed if str(v).strip()}
    if not allowed_norm:
        return
    value_norm = (value or "").strip().lower()
    if not value_norm:
        deny_reasons.append(missing_reason)
        return
    if value_norm not in allowed_norm:
        deny_reasons.append(denied_reason)


def evaluate_boundary(*, provider: str, environment: str, metadata: Dict[str, Any] | None) -> BoundaryEvaluation:
    provider_norm = normalize_provider(provider)
    env_norm = (environment or "").strip().lower()
    normalized = _normalize_metadata(provider_norm, metadata)

    enforce = settings.ENFORCE_DATA_BOUNDARY and (
        env_norm == "production" or settings.ENFORCE_DATA_BOUNDARY_NON_PROD
    )
    if not enforce:
        return BoundaryEvaluation(decision="PERMIT", reason_codes=[], normalized_metadata=normalized)

    deny_reasons: List[str] = []
    consent_reasons: List[str] = []

    approved_connectors = {p.strip().lower() for p in settings.APPROVED_CONNECTOR_PROVIDERS if p.strip()}
    if approved_connectors and provider_norm not in approved_connectors:
        deny_reasons.append(
            f"PROVIDER_NOT_APPROVED: Provider '{provider_norm}' is not in approved connector list."
        )

    if (
        env_norm == "production"
        and settings.BLOCK_GENERIC_PROVIDER_IN_PRODUCTION
        and provider_norm == "generic"
    ):
        deny_reasons.append(
            "GENERIC_PROVIDER_BLOCKED: Generic provider is blocked in production for regulated execution."
        )

    org_id = normalized.get("org_id", "")
    destination_org = normalized.get("destination_org", "")
    if org_id and destination_org and org_id != destination_org:
        deny_reasons.append(
            "CROSS_ORG_DATA_EGRESS_DENIED: destination_org differs from source org_id."
        )
    _validate_allowlist(
        value=destination_org,
        allowed=settings.ALLOWED_DESTINATION_ORGS,
        missing_reason="DESTINATION_ORG_MISSING: destination_org required by boundary allowlist.",
        denied_reason="DESTINATION_ORG_NOT_ALLOWED: destination_org is not allowlisted.",
        deny_reasons=deny_reasons,
    )

    region = normalized.get("region", "")
    destination_region = normalized.get("destination_region", "")
    _validate_allowlist(
        value=destination_region,
        allowed=settings.ALLOWED_DESTINATION_REGIONS,
        missing_reason="DESTINATION_REGION_MISSING: destination_region required by boundary allowlist.",
        denied_reason="DESTINATION_REGION_NOT_ALLOWED: destination_region is not allowlisted.",
        deny_reasons=deny_reasons,
    )

    restricted_classes = {c.strip().lower() for c in settings.RESTRICTED_DATA_CLASSES if c.strip()}
    data_class = (normalized.get("data_classification", "") or "").strip().lower()
    if (
        data_class in restricted_classes
        and region
        and destination_region
        and region != destination_region
    ):
        if settings.CROSS_REGION_RESTRICTED_MODE == "consent":
            consent_reasons.append(
                "CROSS_REGION_RESTRICTED_CONSENT: Restricted data class requires explicit approval for cross-region action."
            )
        else:
            deny_reasons.append(
                "CROSS_REGION_RESTRICTED_DENIED: Restricted data cannot move across regions."
            )

    if provider_norm == "aws":
        _validate_allowlist(
            value=normalized.get("aws_account_id", ""),
            allowed=settings.AWS_ALLOWED_ACCOUNT_IDS,
            missing_reason="AWS_ACCOUNT_MISSING: aws_account_id required by AWS allowlist policy.",
            denied_reason="AWS_ACCOUNT_NOT_ALLOWED: aws_account_id is not allowlisted.",
            deny_reasons=deny_reasons,
        )
        _validate_allowlist(
            value=normalized.get("aws_role_arn", ""),
            allowed=settings.AWS_ALLOWED_ROLE_ARNS,
            missing_reason="AWS_ROLE_ARN_MISSING: aws_role_arn required by AWS allowlist policy.",
            denied_reason="AWS_ROLE_ARN_NOT_ALLOWED: aws_role_arn is not allowlisted.",
            deny_reasons=deny_reasons,
        )

    if provider_norm == "azure":
        _validate_allowlist(
            value=normalized.get("azure_tenant_id", ""),
            allowed=settings.AZURE_ALLOWED_TENANT_IDS,
            missing_reason="AZURE_TENANT_MISSING: azure_tenant_id required by Azure allowlist policy.",
            denied_reason="AZURE_TENANT_NOT_ALLOWED: azure_tenant_id is not allowlisted.",
            deny_reasons=deny_reasons,
        )
        _validate_allowlist(
            value=normalized.get("azure_subscription_id", ""),
            allowed=settings.AZURE_ALLOWED_SUBSCRIPTION_IDS,
            missing_reason=(
                "AZURE_SUBSCRIPTION_MISSING: azure_subscription_id required by Azure allowlist policy."
            ),
            denied_reason="AZURE_SUBSCRIPTION_NOT_ALLOWED: azure_subscription_id is not allowlisted.",
            deny_reasons=deny_reasons,
        )

    if provider_norm == "gcp":
        _validate_allowlist(
            value=normalized.get("gcp_org_id", ""),
            allowed=settings.GCP_ALLOWED_ORG_IDS,
            missing_reason="GCP_ORG_MISSING: gcp_org_id required by GCP allowlist policy.",
            denied_reason="GCP_ORG_NOT_ALLOWED: gcp_org_id is not allowlisted.",
            deny_reasons=deny_reasons,
        )
        _validate_allowlist(
            value=normalized.get("gcp_project_id", ""),
            allowed=settings.GCP_ALLOWED_PROJECT_IDS,
            missing_reason="GCP_PROJECT_MISSING: gcp_project_id required by GCP allowlist policy.",
            denied_reason="GCP_PROJECT_NOT_ALLOWED: gcp_project_id is not allowlisted.",
            deny_reasons=deny_reasons,
        )

    if provider_norm == "salesforce":
        _validate_allowlist(
            value=normalized.get("salesforce_org_id", ""),
            allowed=settings.SALESFORCE_ALLOWED_ORG_IDS,
            missing_reason="SF_ORG_MISSING: salesforce_org_id required by Salesforce allowlist policy.",
            denied_reason="SF_ORG_NOT_ALLOWED: salesforce_org_id is not allowlisted.",
            deny_reasons=deny_reasons,
        )

    if deny_reasons:
        return BoundaryEvaluation(
            decision="DENY",
            reason_codes=deny_reasons + consent_reasons,
            normalized_metadata=normalized,
        )
    if consent_reasons:
        return BoundaryEvaluation(
            decision="CONSENT_NEEDED",
            reason_codes=consent_reasons,
            normalized_metadata=normalized,
        )
    return BoundaryEvaluation(decision="PERMIT", reason_codes=[], normalized_metadata=normalized)

