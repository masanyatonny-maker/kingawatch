def build_detection_context(alert):
    """Build an explanation of why a detection alert was generated."""

    alert_type = alert.get("alert_type")
    source_ip = alert.get("source_ip")
    failed_attempts = alert.get("failed_attempts", 0)
    window = alert.get("detection_window_minutes")
    first_attempt = alert.get("first_attempt")
    last_attempt = alert.get("last_attempt")

    if alert_type == "possible_brute_force":
        reason = (
            f"{failed_attempts} failed SSH login attempts were detected "
            f"from {source_ip} within {window} minutes."
        )

        return {
            "rule_triggered": "SSH brute-force detection",
            "reason": reason,
            "source_ip": source_ip,
            "failed_attempts": failed_attempts,
            "detection_window_minutes": window,
            "first_attempt": first_attempt,
            "last_attempt": last_attempt
        }

    if alert_type == "possible_password_spraying":
        usernames = alert.get("targeted_usernames", [])

        reason = (
            f"{failed_attempts} failed SSH login attempts targeted "
            f"{len(usernames)} usernames from {source_ip} "
            f"within {window} minutes."
        )

        return {
            "rule_triggered": "SSH password-spraying detection",
            "reason": reason,
            "source_ip": source_ip,
            "failed_attempts": failed_attempts,
            "targeted_usernames": usernames,
            "detection_window_minutes": window,
            "first_attempt": first_attempt,
            "last_attempt": last_attempt
        }

    return {
        "rule_triggered": alert_type or "unknown",
        "reason": "No explanation is available for this alert type."
    }
