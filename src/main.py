from log_parser import read_logs
from detector import detect_brute_force, detect_password_spraying
from alert import save_alerts, display_alerts


events = read_logs("data/auth.log")

alerts = detect_brute_force(events)
spraying_alerts = detect_password_spraying(events)

alerts.extend(spraying_alerts)

save_alerts(alerts, "reports/security_alerts.txt")

display_alerts(alerts)

if not alerts:
    print("No security alerts detected.")