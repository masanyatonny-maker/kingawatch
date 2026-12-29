import uuid


def correlate_alerts(alerts):
    """Link alerts that share evidence from the same source IP."""

    visited = set()

    for index, alert in enumerate(alerts):
        if index in visited:
            continue

        source_ip = alert.get("source_ip")
        if not source_ip:
            continue

        group = {index}
        pending = [index]
        visited.add(index)

        while pending:
            current = pending.pop()
            evidence_ids = {
                id(event)
                for event in alerts[current].get("evidence", [])
            }

            if not evidence_ids:
                continue

            for other_index, other in enumerate(alerts):
                if (
                    other_index in visited
                    or other.get("source_ip") != source_ip
                ):
                    continue

                if any(
                    id(event) in evidence_ids
                    for event in other.get("evidence", [])
                ):
                    group.add(other_index)
                    visited.add(other_index)
                    pending.append(other_index)

        if len(group) > 1:
            correlation_id = str(uuid.uuid4())

            for member in group:
                alerts[member]["correlation_id"] = correlation_id

    return alerts
