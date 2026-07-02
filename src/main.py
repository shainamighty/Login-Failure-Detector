from log_parser import read_logs
from detector import detect_brute_force
from alert import save_alerts, display_alerts


events = read_logs("data/auth.log")

alerts = detect_brute_force(events)

save_alerts(alerts, "reports/security_alerts.txt")

display_alerts(alerts)

if not alerts:
    print("No security alerts detected.")

for alert in alerts:
    print("=" * 36)
    print("        SECURITY ALERT")
    print("=" * 36)
    print(f"Alert Type : {alert['type']}")
    print(f"Source IP  : {alert['ip']}")
    print(f"Attempts   : {alert['attempts']}")
    print("=" * 36)