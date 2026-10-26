from datetime import datetime


def validate_detection_parameters(threshold, window_seconds):
    if type(threshold) is not int or threshold <= 0:
        raise ValueError("threshold must be a positive integer")

    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("window_seconds must be a positive integer")


def validate_events(events):
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    required_fields = {"timestamp", "event", "username", "ip"}

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        if not required_fields.issubset(event):
            raise ValueError("each event must contain timestamp, event, username, and ip")

        if not all(isinstance(event[field], str) for field in required_fields):
            raise ValueError("all event fields must be strings")

        if not all(event[field].strip() for field in required_fields):
            raise ValueError("event fields must not be empty")


def detect_brute_force(events, threshold=5, window_seconds=300):
    validate_detection_parameters(threshold, window_seconds)
    validate_events(events)
    failed_attempts = {}
    alerts = []

    for event in events:
        if event["event"] != "FAILED_LOGIN":
            continue

        try:
            timestamp = datetime.strptime(
                event["timestamp"],
                "%Y-%m-%d %H:%M:%S"
            )
        except (ValueError, TypeError):
            continue

        ip = event["ip"]
        username = event["username"]
        key = (ip, username)

        failed_attempts.setdefault(key, []).append((timestamp, event))

    for (ip, username), attempts_list in failed_attempts.items():
        attempts_list.sort(key=lambda item: item[0])

        left = 0
        alert_windows = []

        for right in range(len(attempts_list)):
            current_time = attempts_list[right][0]

            while (
                current_time - attempts_list[left][0]
            ).total_seconds() > window_seconds:
                left += 1

            current_count = right - left + 1

            if current_count >= threshold:
                start_index = left
                end_index = right

                if (
                    alert_windows
                    and start_index <= alert_windows[-1]["end"]
                ):
                    alert_windows[-1]["end"] = end_index
                else:
                    alert_windows.append({
                        "start": start_index,
                        "end": end_index
                    })

        for window in alert_windows:
            episode = attempts_list[
                window["start"]:window["end"] + 1
            ]

            attempts = len(episode)
            first_time, first_event = episode[0]
            last_time, last_event = episode[-1]

            duration = int(
                (last_time - first_time).total_seconds()
            )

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
                "username": username,
                "attempts": attempts,
                "first_seen": first_event["timestamp"],
                "last_seen": last_event["timestamp"],
                "duration": duration
            })

    return alerts



def detect_password_spraying(events, threshold=5, window_seconds=300):
    validate_detection_parameters(threshold, window_seconds)
    validate_events(events)
    failed_attempts = {}
    alerts = []

    for event in events:
        if event["event"] != "FAILED_LOGIN":
            continue

        try:
            timestamp = datetime.strptime(
                event["timestamp"],
                "%Y-%m-%d %H:%M:%S"
            )
        except (ValueError, TypeError):
            continue

        ip = event["ip"]
        failed_attempts.setdefault(ip, []).append(
            (timestamp, event)
        )

    for ip, attempts_list in failed_attempts.items():
        attempts_list.sort(key=lambda item: item[0])

        left = 0
        alert_windows = []

        for right in range(len(attempts_list)):
            current_time = attempts_list[right][0]
            while (
                current_time - attempts_list[left][0]
            ).total_seconds() > window_seconds:
                left += 1

            targeted_users = {
                event["username"]
                for _, event in attempts_list[left:right + 1]
            }

            if len(targeted_users) >= threshold:
                start_index = left
                end_index = right

                if (
                    alert_windows
                    and start_index <= alert_windows[-1]["end"]
                ):
                    alert_windows[-1]["end"] = end_index
                else:
                    alert_windows.append({
                        "start": start_index,
                        "end": end_index
                    })

        for window in alert_windows:
            episode = attempts_list[
                window["start"]:window["end"] + 1
            ]

            users = sorted({
                event["username"]
                for _, event in episode
            })

            first_time = episode[0][0]
            last_time = episode[-1][0]

            alerts.append({
                "type": "PASSWORD_SPRAYING",
                "severity": "MEDIUM",
                "ip": ip,
                "users_targeted": len(users),
                "targeted_users": users,
                "first_seen": first_time.strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "last_seen": last_time.strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "duration": int(
                    (last_time - first_time).total_seconds()
                )
            })

    return alerts
