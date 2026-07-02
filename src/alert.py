def save_alerts(alerts, report_file):
    with open(report_file, "w") as file:
        for alert in alerts:
            file.write("=" * 36 + "\n")
            file.write("        SECURITY ALERT\n")
            file.write("=" * 36 + "\n")
            file.write(f"Alert Type : {alert['type']}\n")
            file.write(f"Severity   : {alert['severity']}\n")
            file.write(f"Source IP  : {alert['ip']}\n")
            file.write(f"Username   : {alert['username']}\n")
            file.write(f"Attempts   : {alert['attempts']}\n")
            file.write(f"Last Seen  : {alert['last_seen']}\n")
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
        print(f"Username   : {alert['username']}")
        print(f"Attempts   : {alert['attempts']}")
        print(f"Last Seen  : {alert['last_seen']}")
        print("=" * 36)            