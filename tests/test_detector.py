from src.detector import detect_brute_force


def create_failed_events(attempts, ip="10.0.0.50", username="admin"):
    events = []

    for i in range(attempts):
        events.append({
            "timestamp": f"2026-06-26 10:00:{i:02d}",
            "event": "FAILED_LOGIN",
            "username": username,
            "ip": ip
        })

    return events


def test_brute_force_below_threshold():
    events = create_failed_events(4)

    alerts = detect_brute_force(events)

    assert alerts == []


def test_brute_force_at_threshold():
    events = create_failed_events(5)

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "BRUTE_FORCE"
    assert alerts[0]["severity"] == "LOW"
    assert alerts[0]["attempts"] == 5


def test_brute_force_medium_severity():
    events = create_failed_events(10)

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "MEDIUM"


def test_brute_force_high_severity():
    events = create_failed_events(20)

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
