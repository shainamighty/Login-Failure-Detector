from datetime import datetime

def detect_brute_force(events, threshold=5):
    failed_attempts = {}
    alerts = []

    for event in events:
        if event["event"] == "FAILED_LOGIN":
            ip = event["ip"]

            if ip not in failed_attempts:
                failed_attempts[ip] = {
                    "attempts": 0,
                    "username": event["username"],
                    "first_seen": event["timestamp"],
                    "last_seen": event["timestamp"]
                }

            failed_attempts[ip]["attempts"] += 1
            failed_attempts[ip]["last_seen"] = event["timestamp"]


    for ip, data in failed_attempts.items():
        if data["attempts"] >= threshold:
            attempts = data["attempts"]

            if attempts >= 20:
                severity = "HIGH"
            elif attempts >= 10:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            start_time = datetime.strptime(
                data["first_seen"],
                "%Y-%m-%d %H:%M:%S"
            )

            end_time = datetime.strptime(
                data["last_seen"],
                "%Y-%m-%d %H:%M:%S"
            )

            duration = int((end_time - start_time).total_seconds())


            alerts.append({
                "type": "BRUTE_FORCE",
                "severity": severity,
                "ip": ip,
                "username": data["username"],
                "attempts": attempts,
                "first_seen": data["first_seen"],
                "last_seen": data["last_seen"],
                "duration": duration
            })

    return alerts        