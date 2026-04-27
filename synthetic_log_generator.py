import random
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple


class SyntheticLogGenerator:
    NORMAL_IPS = [
        "192.168.1.10", "192.168.1.11", "192.168.1.12",
        "10.0.0.1", "10.0.0.2", "10.0.0.3",
        "172.16.0.10", "172.16.0.11"
    ]

    NORMAL_USERS = [
        "admin", "root", "user1", "user2", "developer",
        "testuser", "guest", "sysadmin"
    ]

    DICTIONARY_USERS = [
        "admin", "root", "test", "guest", "user",
        "oracle", "postgres", "mysql", "ftp", "www-data"
    ]

    def __init__(
        self,
        attack_ips: List[str],
        log_format: str = "linux",
        start_time: datetime = None,
        time_window: int = 3600,
        threshold: int = 5
    ):
        self.attack_ips = attack_ips
        self.log_format = log_format.lower()
        self.start_time = start_time or datetime.now()
        self.time_window = timedelta(seconds=time_window)
        self.threshold = threshold
        self.generated_ips = set()

    def generate(
        self,
        num_normal_entries: int = 50,
        num_attack_entries: int = 100,
        attack_intensity: int = None
    ) -> Tuple[List[str], Dict[str, Any]]:
        if attack_intensity is None:
            attack_intensity = max(self.threshold + 5, 20)

        self.generated_ips = set()
        log_lines = []

        end_time = self.start_time + self.time_window

        normal_entries = self._generate_normal_entries(num_normal_entries, end_time)
        attack_entries = self._generate_attack_entries(
            num_attack_entries,
            attack_intensity,
            end_time
        )

        all_entries = normal_entries + attack_entries
        all_entries.sort(key=lambda x: x["timestamp"])

        for entry in all_entries:
            log_line = self._format_log_entry(entry)
            log_lines.append(log_line)

        actual_start = min((e["timestamp"] for e in all_entries), default=self.start_time)
        actual_end = max((e["timestamp"] for e in all_entries), default=end_time)

        metadata = {
            "attack_ips": self.attack_ips.copy(),
            "normal_ips_used": list(self.generated_ips - set(self.attack_ips)),
            "total_entries": len(all_entries),
            "normal_entries": len(normal_entries),
            "attack_entries": len(attack_entries),
            "threshold": self.threshold,
            "time_window_seconds": self.time_window.total_seconds(),
            "start_time": actual_start.isoformat(),
            "end_time": actual_end.isoformat(),
            "configured_start_time": self.start_time.isoformat(),
            "configured_end_time": end_time.isoformat()
        }

        return log_lines, metadata

    def _generate_normal_entries(self, num_entries: int, end_time: datetime) -> List[Dict[str, Any]]:
        entries = []

        for _ in range(num_entries):
            time_offset = random.uniform(0, self.time_window.total_seconds())
            entry_time = self.start_time + timedelta(seconds=time_offset)

            if entry_time > end_time:
                entry_time = end_time - timedelta(seconds=random.uniform(1, 60))

            ip = random.choice(self.NORMAL_IPS)
            self.generated_ips.add(ip)

            username = random.choice(self.NORMAL_USERS)

            success = random.choices([True, False], weights=[0.9, 0.1])[0]

            entries.append({
                "timestamp": entry_time,
                "ip": ip,
                "username": username,
                "success": success,
                "is_attack": False
            })

        return entries

    def _generate_attack_entries(
        self,
        num_entries: int,
        attack_intensity: int,
        end_time: datetime
    ) -> List[Dict[str, Any]]:
        entries = []

        min_attempts_per_ip = max(self.threshold + 2, attack_intensity)

        attack_start_offset = random.uniform(60, self.time_window.total_seconds() * 0.3)
        attack_start = self.start_time + timedelta(seconds=attack_start_offset)

        max_attack_duration = self.time_window.total_seconds() * 0.6

        for attack_ip in self.attack_ips:
            self.generated_ips.add(attack_ip)

            attack_entries_count = random.randint(
                min_attempts_per_ip,
                min_attempts_per_ip + random.randint(10, 30)
            )

            current_attack_time = attack_start

            for i in range(attack_entries_count):
                time_between = random.uniform(1, 15)
                current_attack_time += timedelta(seconds=time_between)

                if current_attack_time > end_time:
                    remaining_attempts = attack_entries_count - i
                    if remaining_attempts > 0:
                        time_available = (end_time - attack_start).total_seconds()
                        if time_available > 0 and remaining_attempts > 0:
                            time_between = time_available / remaining_attempts
                            current_attack_time = attack_start + timedelta(
                                seconds=i * time_between
                            )
                        else:
                            break

                if current_attack_time > end_time:
                    break

                username = random.choice(self.DICTIONARY_USERS)

                entries.append({
                    "timestamp": current_attack_time,
                    "ip": attack_ip,
                    "username": username,
                    "success": False,
                    "is_attack": True
                })

        return entries

    def _format_log_entry(self, entry: Dict[str, Any]) -> str:
        if self.log_format == "linux":
            return self._format_linux_auth_log(entry)
        elif self.log_format == "windows":
            return self._format_windows_security_log(entry)
        else:
            return self._format_linux_auth_log(entry)

    def _format_linux_auth_log(self, entry: Dict[str, Any]) -> str:
        timestamp = entry["timestamp"]
        month_name = timestamp.strftime("%b")
        day = timestamp.day
        time_str = timestamp.strftime("%H:%M:%S")

        ip = entry["ip"]
        username = entry["username"]
        success = entry["success"]

        if success:
            return (
                f"{month_name}  {day} {time_str} server sshd[{random.randint(1000, 99999)}]: "
                f"Accepted password for {username} from {ip} port {random.randint(1024, 65535)} ssh2"
            )
        else:
            if random.random() < 0.5:
                return (
                    f"{month_name}  {day} {time_str} server sshd[{random.randint(1000, 99999)}]: "
                    f"Failed password for {username} from {ip} port {random.randint(1024, 65535)} ssh2"
                )
            else:
                return (
                    f"{month_name}  {day} {time_str} server sshd[{random.randint(1000, 99999)}]: "
                    f"Failed password for invalid user {username} from {ip} port {random.randint(1024, 65535)} ssh2"
                )

    def _format_windows_security_log(self, entry: Dict[str, Any]) -> str:
        timestamp = entry["timestamp"]
        time_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")

        ip = entry["ip"]
        username = entry["username"]
        success = entry["success"]

        event_id = 4624 if success else 4625
        status = "Success" if success else "Failure"

        return (
            f"{time_str} EventID: {event_id} Status: {status} "
            f"TargetUserName: {username} IpAddress: {ip} "
            f"LogonType: 3 WorkstationName: WORKSTATION-{random.randint(1, 100)}"
        )

    def write_log_file(self, file_path: str, log_lines: List[str]) -> None:
        with open(file_path, 'w', encoding='utf-8') as f:
            for line in log_lines:
                f.write(line + '\n')

    def write_metadata_file(self, file_path: str, metadata: Dict[str, Any]) -> None:
        import json
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(metadata, f, indent=2, ensure_ascii=False)
