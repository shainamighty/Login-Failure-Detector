def read_logs(file_path):
    events = []

    with open(file_path, "r") as file:
        for line in file:
            if not line.strip():
                continue

            parts = line.strip().split("|")

            if len(parts) != 4:
                continue

            parts = [part.strip() for part in parts]

            if not all(parts):
                continue

            event = {
                "timestamp": parts[0],
                "event": parts[1],
                "username": parts[2],
                "ip": parts[3]
            }

            events.append(event)

    return events
