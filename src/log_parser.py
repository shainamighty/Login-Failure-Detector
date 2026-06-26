def read_logs(file_path):
    with open(file_path, "r") as file:
        for line in file:
            parts = line.strip().split("|")

            event = {
                "timestamp": parts[0].strip(),
                "event": parts[1].strip(),
                "username": parts[2].strip(),
                "ip": parts[3].strip()
            }

            print(event)


read_logs("data/auth.log")