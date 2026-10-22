from src.detector import detect_brute_force, detect_password_spraying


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



def create_spraying_events(usernames, ip="10.0.0.50"):
    events = []

    for i, username in enumerate(usernames):
        events.append({
            "timestamp": f"2026-06-26 11:00:{i:02d}",
            "event": "FAILED_LOGIN",
            "username": username,
            "ip": ip
        })

    return events


def test_password_spraying_below_threshold():
    events = create_spraying_events([
        "admin", "carlos", "juan", "maria"
    ])

    alerts = detect_password_spraying(events)

    assert alerts == []


def test_password_spraying_at_threshold():
    events = create_spraying_events([
        "admin", "carlos", "juan", "maria", "pedro"
    ])

    alerts = detect_password_spraying(events)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "PASSWORD_SPRAYING"
    assert alerts[0]["severity"] == "MEDIUM"
    assert alerts[0]["users_targeted"] == 5


def test_password_spraying_lists_targeted_users():
    usernames = ["admin", "carlos", "juan", "maria", "pedro"]
    events = create_spraying_events(usernames)

    alerts = detect_password_spraying(events)

    assert alerts[0]["targeted_users"] == sorted(usernames)


def test_password_spraying_counts_unique_users():
    events = create_spraying_events([
        "admin", "admin", "admin", "carlos", "juan"
    ])

    alerts = detect_password_spraying(events)

    assert alerts == []



def test_brute_force_within_time_window():
    events = create_failed_events(5)

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 1
    assert alerts[0]["attempts"] == 5
    assert alerts[0]["duration"] == 4


def test_brute_force_outside_time_window():
    events = [
        {
            "timestamp": "2026-06-26 10:00:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:02:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:04:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:06:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:08:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        }
    ]

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300
    )

    assert alerts == []
