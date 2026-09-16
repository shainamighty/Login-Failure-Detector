def save_alerts(alerts, report_file):
    with open(report_file, "w") as file:
        for alert in alerts:
            file.write("=" * 36 + "\n")
            file.write("        SECURITY ALERT\n")
            file.write("=" * 36 + "\n")
            file.write(f"Alert Type : {alert['type']}\n")
            file.write(f"Severity   : {alert['severity']}\n")
            file.write(f"Source IP  : {alert['ip']}\n")

            if alert["type"] == "BRUTE_FORCE":
                file.write(f"Username   : {alert['username']}\n")
                file.write(f"Attempts   : {alert['attempts']}\n")

            elif alert["type"] == "PASSWORD_SPRAYING":
                file.write(f"Users Targeted : {alert['users_targeted']}\n")
                file.write(f"Targeted Users : {', '.join(alert['targeted_users'])}\n")

            file.write(f"First Seen : {alert['first_seen']}\n")
            file.write(f"Last Seen  : {alert['last_seen']}\n")
            file.write(f"Duration   : {alert['duration']} seconds\n")
            file.write("=" * 36 + "\n\n")


def display_alerts(alerts):
    if not alerts:
        print("No security alerts detected.")
        return

    for alert in alerts:
        print("=" * 36)
        print("        SECURITY ALERT")
        print("=" * 36)
        print(f"Alert Type : {alert['type']}")
        print(f"Severity   : {alert['severity']}")
        print(f"Source IP  : {alert['ip']}")

        if alert["type"] == "BRUTE_FORCE":
            print(f"Username   : {alert['username']}")
            print(f"Attempts   : {alert['attempts']}")

        elif alert["type"] == "PASSWORD_SPRAYING":
            print(f"Users Targeted : {alert['users_targeted']}")
            print(f"Targeted Users : {', '.join(alert['targeted_users'])}")

        print(f"First Seen : {alert['first_seen']}")
        print(f"Last Seen  : {alert['last_seen']}")
        print(f"Duration   : {alert['duration']} seconds")
        print("=" * 36)