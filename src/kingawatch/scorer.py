def calculate_risk(alert):
    """Calculate risk score and severity for a security alert."""

    failed_attempts = alert.get("failed_attempts", 0)

    if failed_attempts < 0:
        raise ValueError("Failed attempts cannot be negative")

    if failed_attempts < 5:
        return {
            "risk_score": 0,
            "severity": "none"
        }

    elif failed_attempts < 10:
        return {
            "risk_score": 30,
            "severity": "low"
        }

    elif failed_attempts < 20:
        return {
            "risk_score": 60,
            "severity": "medium"
        }

    else:
        return {
            "risk_score": 90,
            "severity": "high"
        }
