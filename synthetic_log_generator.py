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
        time_window: int = 3600
    ):
        self.attack_ips = attack_ips
        self.log_format = log_format.lower()
        self.start_time = start_time or datetime.now() - timedelta(hours=2)
        self.time_window = timedelta(seconds=time_window)
        self.generated_ips = set()

    def generate(
        self,
        num_normal_entries: int = 50,
        num_attack_entries: int = 100,
        attack_intensity: int = 20
    ) -> Tuple[List[str], Dict[str, Any]]:
        self.generated_ips = set()
        log_lines = []

        normal_entries = self._generate_normal_entries(num_normal_entries)
        attack_entries = self._generate_attack_entries(num_attack_entries, attack_intensity)

        all_entries = normal_entries + attack_entries
        all_entries.sort(key=lambda x: x["timestamp"])

        for entry in all_entries:
            log_line = self._format_log_entry(entry)
            log_lines.append(log_line)

        metadata = {
            "attack_ips": self.attack_ips.copy(),
            "normal_ips_used": list(self.generated_ips - set(self.attack_ips)),
            "total_entries": len(all_entries),
            "normal_entries": len(normal_entries),
            "attack_entries": len(attack_entries),
            "start_time": self.start_time.isoformat(),
            "end_time": (self.start_time + self.time_window).isoformat()
        }

        return log_lines, metadata

    def _generate_normal_entries(self, num_entries: int) -> List[Dict[str, Any]]:
        entries = []
        current_time = self.start_time

        for _ in range(num_entries):
            time_offset = random.uniform(0, self.time_window.total_seconds())
            entry_time = current_time + timedelta(seconds=time_offset)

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
        attack_intensity: int
    ) -> List[Dict[str, Any]]:
        entries = []

        attack_start = self.start_time + timedelta(
            seconds=random.uniform(60, self.time_window.total_seconds() / 2)
        )

        for attack_ip in self.attack_ips:
            self.generated_ips.add(attack_ip)

            attack_entries_count = random.randint(
                max(attack_intensity, num_entries // len(self.attack_ips)),
                num_entries // len(self.attack_ips) + attack_intensity
            )

            current_attack_time = attack_start

            for i in range(attack_entries_count):
                time_between = random.uniform(1, 30)
                current_attack_time += timedelta(seconds=time_between)

                if current_attack_time > self.start_time + self.time_window:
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
                f"{month_name}  {day} {time_str} server sshd[12345]: "
                f"Accepted password for {username} from {ip} port 22 ssh2"
            )
        else:
            if random.random() < 0.5:
                return (
                    f"{month_name}  {day} {time_str} server sshd[12345]: "
                    f"Failed password for {username} from {ip} port 22 ssh2"
                )
            else:
                return (
                    f"{month_name}  {day} {time_str} server sshd[12345]: "
                    f"Failed password for invalid user {username} from {ip} port 22 ssh2"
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
            f"LogonType: 3 WorkstationName: WORKSTATION"
        )

    def write_log_file(self, file_path: str, log_lines: List[str]) -> None:
        with open(file_path, 'w', encoding='utf-8') as f:
            for line in log_lines:
                f.write(line + '\n')

    def write_metadata_file(self, file_path: str, metadata: Dict[str, Any]) -> None:
        import json
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(metadata, f, indent=2, ensure_ascii=False)
