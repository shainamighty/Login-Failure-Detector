from datetime import datetime


def detect_brute_force(events, threshold=5, window_seconds=300):
    failed_attempts = {}
    alerts = []

    # Agrupar los intentos fallidos por dirección IP.
    for event in events:
        if event["event"] != "FAILED_LOGIN":
            continue

        ip = event["ip"]
        timestamp = datetime.strptime(
            event["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        if ip not in failed_attempts:
            failed_attempts[ip] = []

        failed_attempts[ip].append((timestamp, event))

    # Analizar cada IP por separado.
    for ip, attempts_list in failed_attempts.items():
        attempts_list.sort(key=lambda item: item[0])

        left = 0
        best_window = None

        # Buscar la ventana temporal con más intentos.
        for right in range(len(attempts_list)):
            current_time = attempts_list[right][0]

            while (
                current_time - attempts_list[left][0]
            ).total_seconds() > window_seconds:
                left += 1

            current_count = right - left + 1

            if (
                best_window is None
                or current_count > best_window["attempts"]
            ):
                best_window = {
                    "start": left,
                    "end": right,
                    "attempts": current_count
                }

        if best_window is None:
            continue

        attempts = best_window["attempts"]

        if attempts < threshold:
            continue

        first_event = attempts_list[best_window["start"]][1]
        last_event = attempts_list[best_window["end"]][1]

        first_seen = first_event["timestamp"]
        last_seen = last_event["timestamp"]

        start_time = attempts_list[best_window["start"]][0]
        end_time = attempts_list[best_window["end"]][0]

        duration = int((end_time - start_time).total_seconds())

        if attempts >= 20:
            severity = "HIGH"
        elif attempts >= 10:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        alerts.append({
            "type": "BRUTE_FORCE",
            "severity": severity,
            "ip": ip,
            "username": first_event["username"],
            "attempts": attempts,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "duration": duration
        })

    return alerts


def detect_password_spraying(events, threshold=5):
    failed_users = {}
    alerts = []

    for event in events:
        if event["event"] == "FAILED_LOGIN":
            ip = event["ip"]

            if ip not in failed_users:
                failed_users[ip] = {
                    "users": set(),
                    "first_seen": event["timestamp"],
                    "last_seen": event["timestamp"]
                }

            failed_users[ip]["users"].add(event["username"])
            failed_users[ip]["last_seen"] = event["timestamp"]

    for ip, data in failed_users.items():
        if len(data["users"]) >= threshold:

            targeted_users = sorted(data["users"])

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
                "type": "PASSWORD_SPRAYING",
                "severity": "MEDIUM",
                "ip": ip,
                "users_targeted": len(data["users"]),
                "targeted_users": targeted_users,
                "first_seen": data["first_seen"],
                "last_seen": data["last_seen"],
                "duration": duration
            })

    return alerts