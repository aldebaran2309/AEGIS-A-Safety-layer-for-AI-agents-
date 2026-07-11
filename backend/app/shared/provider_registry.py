from typing import Dict, List


_PROVIDER_ALIASES: Dict[str, str] = {
    "aws": "aws",
    "amazon": "aws",
    "amazon_web_services": "aws",
    "azure": "azure",
    "microsoft_azure": "azure",
    "gcp": "gcp",
    "google_cloud": "gcp",
    "google_cloud_platform": "gcp",
    "salesforce": "salesforce",
    "sfdc": "salesforce",
    "sf": "salesforce",
    "kubernetes": "kubernetes",
    "k8s": "kubernetes",
    "onprem": "onprem",
    "on-prem": "onprem",
    "on_prem": "onprem",
    "onpremise": "onprem",
    "generic": "generic",
}


_PROVIDER_DEFAULT_ADAPTER: Dict[str, str] = {
    "aws": "aws_api_adapter",
    "azure": "azure_api_adapter",
    "gcp": "gcp_api_adapter",
    "salesforce": "salesforce_api_adapter",
    "kubernetes": "kubernetes_adapter",
    "onprem": "shell_adapter",
    "generic": "generic_adapter",
}


def normalize_provider(provider: str) -> str:
    """
    Returns a canonical provider name.
    Unknown values fall back to 'generic' to support top-up integration
    for any cloud/platform through generic governance templates.
    """
    raw = (provider or "").strip().lower()
    if not raw:
        return "generic"
    return _PROVIDER_ALIASES.get(raw, "generic")


def infer_adapter(provider: str, command: str) -> str:
    cmd = (command or "").strip().lower()
    canonical = normalize_provider(provider)

    # Command-level overrides take precedence.
    if "kubectl " in cmd:
        return "kubernetes_adapter"
    if cmd.startswith("aws "):
        return "aws_api_adapter"
    if cmd.startswith("az "):
        return "azure_api_adapter"
    if cmd.startswith("gcloud "):
        return "gcp_api_adapter"
    if cmd.startswith("sf ") or cmd.startswith("sfdx "):
        return "salesforce_api_adapter"
    if cmd.startswith("terraform "):
        return "terraform_adapter"
    if cmd.startswith("ansible ") or cmd.startswith("ansible-playbook "):
        return "ansible_adapter"

    return _PROVIDER_DEFAULT_ADAPTER.get(canonical, "generic_adapter")


def supported_providers() -> List[str]:
    return sorted(set(_PROVIDER_DEFAULT_ADAPTER.keys()))


def provider_aliases() -> Dict[str, str]:
    return dict(_PROVIDER_ALIASES)

