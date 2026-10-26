from src.alert import save_alerts, display_alerts


def test_save_brute_force_alert(tmp_path):
    alerts = [{
        "type": "BRUTE_FORCE",
        "severity": "LOW",
        "ip": "192.168.1.10",
        "username": "admin",
        "attempts": 5,
        "first_seen": "2026-06-26 10:00:00",
        "last_seen": "2026-06-26 10:00:10",
        "duration": 10
    }]

    report_file = tmp_path / "security_alerts.txt"

    save_alerts(alerts, report_file)

    content = report_file.read_text(encoding="utf-8")

    assert "BRUTE_FORCE" in content
    assert "192.168.1.10" in content
    assert "admin" in content
    assert "Attempts   : 5" in content


def test_display_no_alerts(capsys):
    display_alerts([])

    captured = capsys.readouterr()

    assert "No security alerts detected." in captured.out


def test_save_password_spraying_alert(tmp_path):
    alerts = [{
        "type": "PASSWORD_SPRAYING",
        "severity": "MEDIUM",
        "ip": "192.168.1.20",
        "users_targeted": 3,
        "targeted_users": ["admin", "carlos", "maria"],
        "first_seen": "2026-06-26 10:00:00",
        "last_seen": "2026-06-26 10:00:20",
        "duration": 20
    }]

    report_file = tmp_path / "security_alerts.txt"

    save_alerts(alerts, report_file)

    content = report_file.read_text(encoding="utf-8")

    assert "PASSWORD_SPRAYING" in content
    assert "192.168.1.20" in content
    assert "Users Targeted : 3" in content
    assert "admin, carlos, maria" in content


def test_display_brute_force_alert(capsys):
    alerts = [{
        "type": "BRUTE_FORCE",
        "severity": "LOW",
        "ip": "192.168.1.10",
        "username": "admin",
        "attempts": 5,
        "first_seen": "2026-06-26 10:00:00",
        "last_seen": "2026-06-26 10:00:10",
        "duration": 10
    }]

    display_alerts(alerts)

    captured = capsys.readouterr()

    assert "SECURITY ALERT" in captured.out
    assert "BRUTE_FORCE" in captured.out
    assert "192.168.1.10" in captured.out
    assert "Username   : admin" in captured.out
    assert "Attempts   : 5" in captured.out


def test_save_alerts_creates_missing_directory(tmp_path):
    alerts = [{
        "type": "BRUTE_FORCE",
        "severity": "LOW",
        "ip": "192.168.1.10",
        "username": "admin",
        "attempts": 5,
        "first_seen": "2026-06-26 10:00:00",
        "last_seen": "2026-06-26 10:00:10",
        "duration": 10
    }]

    report_file = (
        tmp_path / "new_folder" / "reports" / "security_alerts.txt"
    )

    assert not report_file.parent.exists()

    save_alerts(alerts, report_file)

    assert report_file.exists()

    content = report_file.read_text(encoding="utf-8")
    assert "BRUTE_FORCE" in content
    assert "admin" in content
