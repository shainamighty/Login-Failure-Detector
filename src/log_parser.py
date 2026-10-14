def read_logs(file_path):
    events = []

    with open(file_path, "r") as file:
        for line in file:

            if not line.strip():
                continue

            parts = line.strip().split("|")

            if len(parts) != 4:
                continue

            event = {
                "timestamp": parts[0].strip(),
                "event": parts[1].strip(),
                "username": parts[2].strip(),
                "ip": parts[3].strip()
            }

            events.append(event)

    return events