def detect_brute_force(events, threshold=5):
    failed_attempts = {}
    alerts = []

    for event in events:
        if event["event"] == "FAILED_LOGIN":
            ip = event["ip"]

            if ip not in failed_attempts:
                failed_attempts[ip] = {
                    "attempts": 0,
                    "username": event["username"]
                }

            failed_attempts[ip]["attempts"] += 1

    for ip, data in failed_attempts.items():
        if data["attempts"] >= threshold:
            alerts.append({
                "type": "BRUTE_FORCE",
                "ip": ip,
                "username": data["username"],
                "attempts": data["attempts"]
            })

    return alerts        