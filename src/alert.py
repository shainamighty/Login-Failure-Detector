
from pathlib import Path


def format_alert(alert):
    lines = [
        "=" * 36,
        "        SECURITY ALERT",
        "=" * 36,
        f"Alert Type : {alert['type']}",
        f"Severity   : {alert['severity']}",
        f"Source IP  : {alert['ip']}"
    ]

    if alert["type"] == "BRUTE_FORCE":
        lines.append(f"Username   : {alert['username']}")
        lines.append(f"Attempts   : {alert['attempts']}")

    elif alert["type"] == "PASSWORD_SPRAYING":
        lines.append(
            f"Users Targeted : {alert['users_targeted']}"
        )
        lines.append(
            f"Targeted Users : {', '.join(alert['targeted_users'])}"
        )

    lines.extend([
        f"First Seen : {alert['first_seen']}",
        f"Last Seen  : {alert['last_seen']}",
        f"Duration   : {alert['duration']} seconds",
        "=" * 36
    ])

    return "\n".join(lines)


def save_alerts(alerts, report_file):
    report_path = Path(report_file)

    report_path.parent.mkdir(parents=True, exist_ok=True)

    with report_path.open("w", encoding="utf-8") as file:
        for alert in alerts:
            file.write(format_alert(alert))
            file.write("\n\n")


def display_alerts(alerts):
    if not alerts:
        print("No security alerts detected.")
        return

    for alert in alerts:
        print(format_alert(alert))
