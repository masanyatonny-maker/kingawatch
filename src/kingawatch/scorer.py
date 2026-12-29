def calculate_risk(alert):
    """Calculate risk score and severity for a security alert."""

    if alert.get("alert_type") == "possible_password_spraying":
        distinct_usernames = alert.get("distinct_usernames", 0)

        if distinct_usernames < 0:
            raise ValueError("Distinct usernames cannot be negative")

        threshold = alert.get("detection_threshold", 5)

        if threshold < 1:
            raise ValueError("Detection threshold must be at least 1")

        high_threshold = max(10, threshold * 2)

        if distinct_usernames < threshold:
            return {"risk_score": 0, "severity": "none"}

        if distinct_usernames < high_threshold:
            return {"risk_score": 60, "severity": "medium"}

        return {"risk_score": 90, "severity": "high"}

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
