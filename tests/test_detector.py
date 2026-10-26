import pytest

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



def test_brute_force_detects_separate_episodes():
    events = []

    for i in range(5):
        events.append({
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        })

    for i in range(5):
        events.append({
            "timestamp": f"2026-06-26 11:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        })

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 2
    assert alerts[0]["attempts"] == 5
    assert alerts[1]["attempts"] == 5
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[1]["first_seen"] == "2026-06-26 11:00:00"



def test_brute_force_ignores_invalid_timestamp():
    events = [
        {
            "timestamp": "fecha-invalida",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:00:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:00:01",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:00:02",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:00:03",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        },
        {
            "timestamp": "2026-06-26 10:00:04",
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

    assert len(alerts) == 1
    assert alerts[0]["attempts"] == 5



def test_password_spraying_ignores_invalid_timestamp():
    events = [
        {
            "timestamp": "fecha-invalida",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.60"
        },
        {
            "timestamp": "2026-06-26 10:00:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.60"
        },
        {
            "timestamp": "2026-06-26 10:00:01",
            "event": "FAILED_LOGIN",
            "username": "maria",
            "ip": "10.0.0.60"
        },
        {
            "timestamp": "2026-06-26 10:00:02",
            "event": "FAILED_LOGIN",
            "username": "juan",
            "ip": "10.0.0.60"
        },
        {
            "timestamp": "2026-06-26 10:00:03",
            "event": "FAILED_LOGIN",
            "username": "lucia",
            "ip": "10.0.0.60"
        },
        {
            "timestamp": "2026-06-26 10:00:04",
            "event": "FAILED_LOGIN",
            "username": "pedro",
            "ip": "10.0.0.60"
        }
    ]

    alerts = detect_password_spraying(events, threshold=5)

    assert len(alerts) == 1
    assert alerts[0]["users_targeted"] == 5
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[0]["last_seen"] == "2026-06-26 10:00:04"



def test_brute_force_at_exact_window_boundary():
    events = [
        {
            "timestamp": f"2026-06-26 10:0{i}:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.70"
        }
        for i in range(5)
    ]

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=240
    )

    assert len(alerts) == 1
    assert alerts[0]["attempts"] == 5
    assert alerts[0]["duration"] == 240



def test_password_spraying_outside_time_window():
    events = []

    for i, username in enumerate(
        ["admin", "maria", "juan", "lucia", "pedro"]
    ):
        events.append({
            "timestamp": f"2026-06-26 10:0{i}:00",
            "event": "FAILED_LOGIN",
            "username": username,
            "ip": "10.0.0.80"
        })

    for i, event in enumerate(events):
        event["timestamp"] = f"2026-06-26 10:{i * 10:02d}:00"

    alerts = detect_password_spraying(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 0



def test_password_spraying_within_time_window():
    events = [
        {
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": f"user{i}",
            "ip": "192.168.1.100"
        }
        for i in range(5)
    ]

    alerts = detect_password_spraying(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 1
    assert alerts[0]["type"] == "PASSWORD_SPRAYING"
    assert alerts[0]["users_targeted"] == 5



def test_brute_force_merges_overlapping_windows():
    events = [
        {
            "timestamp": timestamp,
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.100"
        }
        for timestamp in [
            "2026-06-26 10:00:00",
            "2026-06-26 10:01:00",
            "2026-06-26 10:02:00",
            "2026-06-26 10:03:00",
            "2026-06-26 10:04:00",
            "2026-06-26 10:05:00",
            "2026-06-26 10:06:00"
        ]
    ]

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 1
    assert alerts[0]["attempts"] == 7
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[0]["last_seen"] == "2026-06-26 10:06:00"
    assert alerts[0]["duration"] == 360


def test_password_spraying_merges_overlapping_windows():
    timestamps = [
        "2026-06-26 10:00:00",
        "2026-06-26 10:01:00",
        "2026-06-26 10:02:00",
        "2026-06-26 10:03:00",
        "2026-06-26 10:04:00",
        "2026-06-26 10:05:00",
        "2026-06-26 10:06:00"
    ]

    events = [
        {
            "timestamp": timestamp,
            "event": "FAILED_LOGIN",
            "username": f"user{i}",
            "ip": "192.168.1.100"
        }
        for i, timestamp in enumerate(timestamps)
    ]

    alerts = detect_password_spraying(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 1
    assert alerts[0]["users_targeted"] == 7
    assert alerts[0]["targeted_users"] == [
        "user0",
        "user1",
        "user2",
        "user3",
        "user4",
        "user5",
        "user6"
    ]
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[0]["last_seen"] == "2026-06-26 10:06:00"
    assert alerts[0]["duration"] == 360


def test_password_spraying_detects_separate_episodes():
    events = []

    for i in range(5):
        events.append({
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": f"user{i}",
            "ip": "192.168.1.100"
        })

    for i in range(5, 10):
        events.append({
            "timestamp": f"2026-06-26 11:00:0{i - 5}",
            "event": "FAILED_LOGIN",
            "username": f"user{i}",
            "ip": "192.168.1.100"
        })

    alerts = detect_password_spraying(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 2

    assert alerts[0]["users_targeted"] == 5
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[0]["last_seen"] == "2026-06-26 10:00:04"

    assert alerts[1]["users_targeted"] == 5
    assert alerts[1]["first_seen"] == "2026-06-26 11:00:00"
    assert alerts[1]["last_seen"] == "2026-06-26 11:00:04"



def test_brute_force_does_not_merge_separate_episodes_with_noise():
    events = []

    for i in range(5):
        events.append({
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.100"
        })

    events.extend([
        {
            "timestamp": "2026-06-26 10:20:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.100"
        },
        {
            "timestamp": "2026-06-26 10:30:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.100"
        }
    ])

    for i in range(5):
        events.append({
            "timestamp": f"2026-06-26 11:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.100"
        })

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300
    )

    assert len(alerts) == 2

    assert alerts[0]["attempts"] == 5
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[0]["last_seen"] == "2026-06-26 10:00:04"

    assert alerts[1]["attempts"] == 5
    assert alerts[1]["first_seen"] == "2026-06-26 11:00:00"
    assert alerts[1]["last_seen"] == "2026-06-26 11:00:04"



@pytest.mark.parametrize("threshold", [0, -1, 1.5, "cinco"])
def test_brute_force_rejects_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        detect_brute_force([], threshold=threshold)


@pytest.mark.parametrize("window_seconds", [0, -1, 1.5, "300"])
def test_brute_force_rejects_invalid_window(window_seconds):
    with pytest.raises(ValueError):
        detect_brute_force([], window_seconds=window_seconds)


@pytest.mark.parametrize("threshold", [0, -1, 1.5, "cinco"])
def test_password_spraying_rejects_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        detect_password_spraying([], threshold=threshold)


@pytest.mark.parametrize("window_seconds", [0, -1, 1.5, "300"])
def test_password_spraying_rejects_invalid_window(window_seconds):
    with pytest.raises(ValueError):
        detect_password_spraying([], window_seconds=window_seconds)



@pytest.mark.parametrize("events", [None, "not a list", 123])
def test_brute_force_rejects_invalid_events(events):
    with pytest.raises(ValueError):
        detect_brute_force(events)


@pytest.mark.parametrize("events", [None, "not a list", 123])
def test_password_spraying_rejects_invalid_events(events):
    with pytest.raises(ValueError):
        detect_password_spraying(events)


def test_brute_force_does_not_combine_different_users():
    events = []

    for i in range(3):
        events.append({
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        })

    for i in range(2):
        events.append({
            "timestamp": f"2026-06-26 10:00:0{i + 3}",
            "event": "FAILED_LOGIN",
            "username": "maria",
            "ip": "10.0.0.50"
        })

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300
    )

    assert alerts == []


@pytest.mark.parametrize("invalid_event", [
    None,
    "not a dictionary",
    123,
    [],
])
def test_brute_force_rejects_non_dictionary_events(invalid_event):
    with pytest.raises(ValueError):
        detect_brute_force([invalid_event])


@pytest.mark.parametrize("invalid_event", [
    None,
    "not a dictionary",
    123,
    [],
])
def test_password_spraying_rejects_non_dictionary_events(invalid_event):
    with pytest.raises(ValueError):
        detect_password_spraying([invalid_event])


@pytest.mark.parametrize("missing_field", [
    "timestamp",
    "event",
    "username",
    "ip",
])
def test_brute_force_rejects_events_with_missing_fields(missing_field):
    event = {
        "timestamp": "2026-06-26 10:00:00",
        "event": "FAILED_LOGIN",
        "username": "admin",
        "ip": "10.0.0.50",
    }
    del event[missing_field]

    with pytest.raises(ValueError):
        detect_brute_force([event])


def test_brute_force_rejects_non_string_event_fields():
    event = {
        "timestamp": "2026-06-26 10:00:00",
        "event": "FAILED_LOGIN",
        "username": "admin",
        "ip": 123,
    }

    with pytest.raises(ValueError):
        detect_brute_force([event])


@pytest.mark.parametrize("empty_field", [
    "timestamp",
    "event",
    "username",
    "ip",
])
def test_brute_force_rejects_empty_event_fields(empty_field):
    event = {
        "timestamp": "2026-06-26 10:00:00",
        "event": "FAILED_LOGIN",
        "username": "admin",
        "ip": "10.0.0.50",
    }

    event[empty_field] = ""

    with pytest.raises(ValueError):
        detect_brute_force([event])


@pytest.mark.parametrize("empty_field", [
    "timestamp",
    "event",
    "username",
    "ip",
])
def test_password_spraying_rejects_empty_event_fields(empty_field):
    event = {
        "timestamp": "2026-06-26 10:00:00",
        "event": "FAILED_LOGIN",
        "username": "admin",
        "ip": "10.0.0.50",
    }

    event[empty_field] = ""

    with pytest.raises(ValueError):
        detect_password_spraying([event])


def test_brute_force_rejects_whitespace_only_fields():
    event = {
        "timestamp": "2026-06-26 10:00:00",
        "event": "FAILED_LOGIN",
        "username": "   ",
        "ip": "10.0.0.50",
    }

    with pytest.raises(ValueError):
        detect_brute_force([event])


def test_brute_force_does_not_merge_non_overlapping_episodes():
    events = [
        {
            "timestamp": "2026-06-26 10:00:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:01",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:02",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:03",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:04",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:10:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:10:01",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:10:02",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:10:03",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:10:04",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
    ]

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300,
    )

    assert len(alerts) == 2
    assert alerts[0]["attempts"] == 5
    assert alerts[1]["attempts"] == 5


def test_password_spraying_does_not_merge_non_overlapping_episodes():
    events = []

    for i in range(5):
        events.append({
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "FAILED_LOGIN",
            "username": f"user{i}",
            "ip": "10.0.0.50",
        })

    for i in range(5):
        events.append({
            "timestamp": f"2026-06-26 10:10:0{i}",
            "event": "FAILED_LOGIN",
            "username": f"user{i + 5}",
            "ip": "10.0.0.50",
        })

    alerts = detect_password_spraying(
        events,
        threshold=5,
        window_seconds=300,
    )

    assert len(alerts) == 2
    assert alerts[0]["users_targeted"] == 5
    assert alerts[1]["users_targeted"] == 5
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[1]["first_seen"] == "2026-06-26 10:10:00"


def test_brute_force_detects_events_out_of_order():
    events = [
        {
            "timestamp": "2026-06-26 10:00:04",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:01",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:03",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:02",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
    ]

    alerts = detect_brute_force(
        events,
        threshold=5,
        window_seconds=300,
    )

    assert len(alerts) == 1
    assert alerts[0]["attempts"] == 5
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[0]["last_seen"] == "2026-06-26 10:00:04"
    assert alerts[0]["duration"] == 4


def test_password_spraying_detects_events_out_of_order():
    events = [
        {
            "timestamp": "2026-06-26 10:00:04",
            "event": "FAILED_LOGIN",
            "username": "pedro",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:01",
            "event": "FAILED_LOGIN",
            "username": "carlos",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:03",
            "event": "FAILED_LOGIN",
            "username": "lucia",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:00",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50",
        },
        {
            "timestamp": "2026-06-26 10:00:02",
            "event": "FAILED_LOGIN",
            "username": "maria",
            "ip": "10.0.0.50",
        },
    ]

    alerts = detect_password_spraying(
        events,
        threshold=5,
        window_seconds=300,
    )

    assert len(alerts) == 1
    assert alerts[0]["users_targeted"] == 5
    assert alerts[0]["targeted_users"] == [
        "admin",
        "carlos",
        "lucia",
        "maria",
        "pedro",
    ]
    assert alerts[0]["first_seen"] == "2026-06-26 10:00:00"
    assert alerts[0]["last_seen"] == "2026-06-26 10:00:04"
    assert alerts[0]["duration"] == 4


def test_brute_force_counts_attempts_with_identical_timestamps():
    events = [
        {
            "timestamp": "2026-06-26 10:01:15",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.50"
        },
        {
            "timestamp": "2026-06-26 10:01:15",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.50"
        },
        {
            "timestamp": "2026-06-26 10:01:15",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.50"
        }
    ]

    alerts = detect_brute_force(events, threshold=3)

    assert len(alerts) == 1
    assert alerts[0]["attempts"] == 3
    assert alerts[0]["duration"] == 0


def test_password_spraying_counts_users_with_identical_timestamps():
    events = [
        {
            "timestamp": "2026-06-26 10:01:15",
            "event": "FAILED_LOGIN",
            "username": "admin",
            "ip": "192.168.1.50"
        },
        {
            "timestamp": "2026-06-26 10:01:15",
            "event": "FAILED_LOGIN",
            "username": "maria",
            "ip": "192.168.1.50"
        },
        {
            "timestamp": "2026-06-26 10:01:15",
            "event": "FAILED_LOGIN",
            "username": "leandro",
            "ip": "192.168.1.50"
        }
    ]

    alerts = detect_password_spraying(events, threshold=3)

    assert len(alerts) == 1
    assert alerts[0]["users_targeted"] == 3
    assert alerts[0]["targeted_users"] == [
        "admin",
        "leandro",
        "maria"
    ]
    assert alerts[0]["duration"] == 0



def test_brute_force_ignores_successful_logins():
    events = [
        {
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "SUCCESS_LOGIN",
            "username": "admin",
            "ip": "10.0.0.50"
        }
        for i in range(5)
    ]

    alerts = detect_brute_force(events, threshold=5)

    assert alerts == []


def test_password_spraying_ignores_successful_logins():
    events = [
        {
            "timestamp": f"2026-06-26 10:00:0{i}",
            "event": "SUCCESS_LOGIN",
            "username": username,
            "ip": "10.0.0.50"
        }
        for i, username in enumerate(
            ["admin", "carlos", "juan", "maria", "pedro"]
        )
    ]

    alerts = detect_password_spraying(events, threshold=5)

    assert alerts == []
