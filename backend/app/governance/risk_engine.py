def calculate_risk(action_type: str, blast_radius_score: float) -> dict:
    """
    Computes a risk factor from 0.0 to 1.0 based on action type and blast radius score.
    """
    # Base risk by action type
    action_lower = action_type.lower()
    if "delete" in action_lower or "drop" in action_lower:
        base_risk = 0.8
    elif "db" in action_lower or "database" in action_lower or "sql" in action_lower:
        base_risk = 0.6
    elif "archive" in action_lower or "scale" in action_lower or "throttle" in action_lower:
        base_risk = 0.4
    elif "restart" in action_lower:
        base_risk = 0.3
    else:
        base_risk = 0.1

    # Blast radius scaling factor
    # Scale risk based on the blast radius score (0-100)
    scale_factor = blast_radius_score / 100.0
    
    # Combined risk calculation
    risk_score = min(base_risk + (scale_factor * 0.4), 1.0)

    # Classify risk level
    if risk_score >= 0.8:
        level = "CRITICAL"
    elif risk_score >= 0.5:
        level = "HIGH"
    elif risk_score >= 0.2:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "risk_score": round(risk_score, 2),
        "risk_level": level
    }
