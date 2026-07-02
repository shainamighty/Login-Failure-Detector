def detect_brute_force(events, threshold=5):
    failed_attempts = {}
    alerts = []

    for event in events:
        if event["event"] == "FAILED_LOGIN":
            ip = event["ip"]

            if ip not in failed_attempts:
                failed_attempts[ip] = 0

            failed_attempts[ip] += 1

    for ip, attempts in failed_attempts.items():
        if attempts >= threshold:
            alerts.append({
                "type": "BRUTE_FORCE",
                "ip": ip,
                "attempts": attempts
            })

    return alerts