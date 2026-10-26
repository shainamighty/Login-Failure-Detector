
from src.log_parser import read_logs


def test_read_logs_valid_line(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "2026-06-26 10:00:01 | SUCCESS_LOGIN | leandro | 192.168.1.20\n",
        encoding="utf-8"
    )

    events = read_logs(log_file)

    assert len(events) == 1
    assert events[0] == {
        "timestamp": "2026-06-26 10:00:01",
        "event": "SUCCESS_LOGIN",
        "username": "leandro",
        "ip": "192.168.1.20"
    }


def test_read_logs_ignores_empty_lines(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "\n"
        "2026-06-26 10:00:01 | SUCCESS_LOGIN | leandro | 192.168.1.20\n"
        "\n",
        encoding="utf-8"
    )

    events = read_logs(log_file)

    assert len(events) == 1
    assert events[0]["username"] == "leandro"


def test_read_logs_ignores_malformed_lines(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "ESTA ES UNA LINEA CORRUPTA\n"
        "2026-06-26 10:00:01 | SUCCESS_LOGIN | leandro\n"
        "2026-06-26 10:00:02 | FAILED_LOGIN | admin | 10.0.0.50\n",
        encoding="utf-8"
    )

    events = read_logs(log_file)

    assert len(events) == 1
    assert events[0]["event"] == "FAILED_LOGIN"
    assert events[0]["username"] == "admin"



def test_read_logs_preserves_event_order(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "2026-06-26 10:00:01 | SUCCESS_LOGIN | leandro | 192.168.1.20\n"
        "LINEA INVALIDA\n"
        "2026-06-26 10:00:03 | FAILED_LOGIN | admin | 10.0.0.50\n"
        "\n"
        "2026-06-26 10:00:05 | SUCCESS_LOGIN | maria | 192.168.1.30\n",
        encoding="utf-8"
    )

    events = read_logs(log_file)

    assert len(events) == 3
    assert [event["username"] for event in events] == [
        "leandro",
        "admin",
        "maria"
    ]


def test_read_logs_ignores_lines_with_empty_fields(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "2026-06-26 10:00:01 | FAILED_LOGIN | admin | \n"
        "2026-06-26 10:00:02 | FAILED_LOGIN | | 10.0.0.50\n"
        "2026-06-26 10:00:03 | FAILED_LOGIN | maria | 10.0.0.51\n",
        encoding="utf-8"
    )

    events = read_logs(log_file)

    assert len(events) == 1
    assert events[0]["username"] == "maria"
    assert events[0]["ip"] == "10.0.0.51"
