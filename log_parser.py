import re
from datetime import datetime
from typing import List, Dict, Any, Optional


class LogEntry:
    def __init__(
        self,
        timestamp: datetime,
        source_ip: str,
        username: str,
        success: bool,
        raw_line: str
    ):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.username = username
        self.success = success
        self.raw_line = raw_line

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "username": self.username,
            "success": self.success,
            "raw_line": self.raw_line
        }


class LinuxAuthLogParser:
    MONTH_MAP = {
        'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
        'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12
    }

    def parse(self, line: str) -> Optional[LogEntry]:
        line = line.strip()
        if not line:
            return None

        entry = self._parse_ssh_failed(line)
        if entry:
            return entry

        entry = self._parse_ssh_success(line)
        if entry:
            return entry

        return None

    def _parse_ssh_failed(self, line: str) -> Optional[LogEntry]:
        patterns = [
            r'(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2}).*Failed password for (\w+) from (\d+\.\d+\.\d+\.\d+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2}).*Failed password for invalid user (\w+) from (\d+\.\d+\.\d+\.\d+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2}).*PAM \d+ more authentication failures.*rhost=(\d+\.\d+\.\d+\.\d+).*user=(\w+)',
        ]

        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                groups = match.groups()
                if len(groups) == 7:
                    month, day, hour, minute, second, username, ip = groups
                elif len(groups) == 6:
                    month, day, hour, minute, second, ip, username = groups
                else:
                    continue

                timestamp = self._parse_timestamp(month, day, hour, minute, second)
                return LogEntry(
                    timestamp=timestamp,
                    source_ip=ip,
                    username=username,
                    success=False,
                    raw_line=line
                )

        return None

    def _parse_ssh_success(self, line: str) -> Optional[LogEntry]:
        patterns = [
            r'(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2}).*Accepted password for (\w+) from (\d+\.\d+\.\d+\.\d+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2}).*session opened for user (\w+) by.*rhost=(\d+\.\d+\.\d+\.\d+)',
        ]

        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                groups = match.groups()
                month, day, hour, minute, second, username, ip = groups

                timestamp = self._parse_timestamp(month, day, hour, minute, second)
                return LogEntry(
                    timestamp=timestamp,
                    source_ip=ip,
                    username=username,
                    success=True,
                    raw_line=line
                )

        return None

    def _parse_timestamp(self, month: str, day: str, hour: str, minute: str, second: str) -> datetime:
        current_year = datetime.now().year
        month_num = self.MONTH_MAP.get(month, 1)
        return datetime(
            year=current_year,
            month=month_num,
            day=int(day),
            hour=int(hour),
            minute=int(minute),
            second=int(second)
        )


class WindowsSecurityLogParser:
    EVENT_ID_SUCCESS = 4624
    EVENT_ID_FAILURE = 4625

    def parse(self, line: str) -> Optional[LogEntry]:
        line = line.strip()
        if not line:
            return None

        entry = self._parse_evtx_format(line)
        if entry:
            return entry

        entry = self._parse_text_format(line)
        if entry:
            return entry

        return None

    def _parse_evtx_format(self, line: str) -> Optional[LogEntry]:
        patterns = [
            r'<TimeCreated SystemTime="([^"]+)"/>.*<EventID>(\d+)</EventID>.*<Data Name="TargetUserName">([^<]+)</Data>.*<Data Name="IpAddress">([^<]+)</Data>',
            r'<TimeCreated SystemTime="([^"]+)"/>.*<EventID>(\d+)</EventID>.*<Data Name="IpAddress">([^<]+)</Data>.*<Data Name="TargetUserName">([^<]+)</Data>',
        ]

        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                groups = match.groups()
                if len(groups) == 4:
                    time_str, event_id, username, ip = groups
                elif len(groups) == 4:
                    time_str, event_id, ip, username = groups
                else:
                    continue

                try:
                    timestamp = self._parse_windows_timestamp(time_str)
                    event_id = int(event_id)
                    success = event_id == self.EVENT_ID_SUCCESS

                    return LogEntry(
                        timestamp=timestamp,
                        source_ip=ip,
                        username=username,
                        success=success,
                        raw_line=line
                    )
                except (ValueError, KeyError):
                    continue

        return None

    def _parse_text_format(self, line: str) -> Optional[LogEntry]:
        patterns = [
            r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*EventID:\s*(\d+).*TargetUserName:\s*(\w+).*IpAddress:\s*(\d+\.\d+\.\d+\.\d+)',
            r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*EventID:\s*(\d+).*IpAddress:\s*(\d+\.\d+\.\d+\.\d+).*TargetUserName:\s*(\w+)',
        ]

        for pattern in patterns:
            match = re.search(pattern, line)
            if match:
                groups = match.groups()
                if len(groups) == 4:
                    time_str, event_id, username, ip = groups
                elif len(groups) == 4:
                    time_str, event_id, ip, username = groups
                else:
                    continue

                try:
                    timestamp = datetime.strptime(time_str, '%Y-%m-%d %H:%M:%S')
                    event_id = int(event_id)
                    success = event_id == self.EVENT_ID_SUCCESS

                    return LogEntry(
                        timestamp=timestamp,
                        source_ip=ip,
                        username=username,
                        success=success,
                        raw_line=line
                    )
                except (ValueError, KeyError):
                    continue

        return None

    def _parse_windows_timestamp(self, time_str: str) -> datetime:
        formats = [
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%d %H:%M:%S',
        ]

        for fmt in formats:
            try:
                return datetime.strptime(time_str, fmt)
            except ValueError:
                continue

        return datetime.now()


class LogParser:
    def __init__(self, log_format: str = 'linux'):
        self.log_format = log_format.lower()
        if self.log_format == 'linux':
            self.parser = LinuxAuthLogParser()
        elif self.log_format == 'windows':
            self.parser = WindowsSecurityLogParser()
        else:
            raise ValueError(f"Unsupported log format: {log_format}")

    def parse_file(self, file_path: str) -> List[LogEntry]:
        entries = []
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                entry = self.parser.parse(line)
                if entry:
                    entries.append(entry)
        return entries

    def parse_lines(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            entry = self.parser.parse(line)
            if entry:
                entries.append(entry)
        return entries
