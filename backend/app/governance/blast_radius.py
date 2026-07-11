import os
import json
from typing import Dict

CMDB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data_plane", "cmdb.json"))

def load_cmdb() -> Dict:
    if os.path.exists(CMDB_PATH):
        try:
            with open(CMDB_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"services": {}}

def calculate_blast_radius(service_id: str, environment: str, reversibility: str) -> Dict:
    cmdb = load_cmdb()
    services = cmdb.get("services", {})
    
    # Simple dependency traversal: count services depending directly or indirectly on this service_id
    dependent_count = 0
    impacted_services = []

    # Map who depends on what
    # service_id -> list of services that have it in dependencies
    def get_dependents(sid: str):
        deps = []
        for name, info in services.items():
            if sid in info.get("dependencies", []):
                deps.append(name)
        return deps

    # Breadth-first search for downstream dependents
    queue = get_dependents(service_id)
    visited = set(queue)
    while queue:
        current = queue.pop(0)
        impacted_services.append(current)
        for dep in get_dependents(current):
            if dep not in visited:
                visited.add(dep)
                queue.append(dep)
                
    dependent_count = len(impacted_services)

    # Base score by environment
    env_lower = environment.lower()
    if env_lower == "production":
        base_score = 50
    elif env_lower == "staging":
        base_score = 20
    else:
        base_score = 5

    # Dependency penalty
    dep_score = dependent_count * 15

    # Total score calculation
    raw_score = base_score + dep_score

    # Multiplier for irreversible actions
    if reversibility.lower() == "irreversible":
        raw_score *= 2

    # Cap score at 100
    final_score = min(raw_score, 100)

    # Risk level classification
    if final_score >= 80:
        level = "CRITICAL"
    elif final_score >= 50:
        level = "HIGH"
    elif final_score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "score": final_score,
        "impact_level": level,
        "impacted_service_count": dependent_count,
        "impacted_services": impacted_services
    }
