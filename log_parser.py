import re
import sys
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
            r'(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2}).*Failed\s+password\s+for\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2}).*Failed\s+password\s+for\s+invalid\s+user\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2}).*PAM.*authentication.*fail.*rhost=(\d+\.\d+\.\d+\.\d+).*user=(\S+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2}).*Connection\s+closed\s+by.*\s+(\d+\.\d+\.\d+\.\d+).*user\s+(\S+)',
        ]

        for pattern in patterns:
            try:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    groups = match.groups()
                    if len(groups) >= 7:
                        month, day, hour, minute, second = groups[:5]
                        if len(groups) == 7:
                            username, ip = groups[5], groups[6]
                        else:
                            username, ip = groups[6], groups[5]

                        timestamp = self._parse_timestamp(month, day, hour, minute, second, line)
                        if timestamp:
                            return LogEntry(
                                timestamp=timestamp,
                                source_ip=ip,
                                username=username,
                                success=False,
                                raw_line=line
                            )
            except Exception as e:
                print(f"警告: 解析日志行失败 - {str(e)}", file=sys.stderr)
                print(f"  行内容: {line[:100]}...", file=sys.stderr)
                continue

        return None

    def _parse_ssh_success(self, line: str) -> Optional[LogEntry]:
        patterns = [
            r'(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2}).*Accepted\s+password\s+for\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2}).*session\s+opened\s+for\s+user\s+(\S+).*rhost=(\d+\.\d+\.\d+\.\d+)',
            r'(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2}).*Accepted\s+publickey\s+for\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)',
        ]

        for pattern in patterns:
            try:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    groups = match.groups()
                    if len(groups) >= 7:
                        month, day, hour, minute, second = groups[:5]
                        username, ip = groups[5], groups[6]

                        timestamp = self._parse_timestamp(month, day, hour, minute, second, line)
                        if timestamp:
                            return LogEntry(
                                timestamp=timestamp,
                                source_ip=ip,
                                username=username,
                                success=True,
                                raw_line=line
                            )
            except Exception as e:
                print(f"警告: 解析日志行失败 - {str(e)}", file=sys.stderr)
                print(f"  行内容: {line[:100]}...", file=sys.stderr)
                continue

        return None

    def _parse_timestamp(self, month: str, day: str, hour: str, minute: str, second: str, raw_line: str = "") -> Optional[datetime]:
        try:
            current_year = datetime.now().year
            month_num = self.MONTH_MAP.get(month.capitalize(), 1)
            day_int = int(day)
            hour_int = int(hour)
            minute_int = int(minute)
            second_int = int(second)

            if day_int < 1 or day_int > 31:
                raise ValueError(f"无效的日期: {day_int}")
            if hour_int < 0 or hour_int > 23:
                raise ValueError(f"无效的小时: {hour_int}")
            if minute_int < 0 or minute_int > 59:
                raise ValueError(f"无效的分钟: {minute_int}")
            if second_int < 0 or second_int > 59:
                raise ValueError(f"无效的秒: {second_int}")

            return datetime(
                year=current_year,
                month=month_num,
                day=day_int,
                hour=hour_int,
                minute=minute_int,
                second=second_int
            )
        except Exception as e:
            print(f"警告: 时间戳解析失败 - {str(e)}", file=sys.stderr)
            if raw_line:
                print(f"  行内容: {raw_line[:100]}...", file=sys.stderr)
            return None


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
            r'<TimeCreated\s+SystemTime="([^"]+)".*?<EventID>(\d+)</EventID>.*?<Data\s+Name="TargetUserName">([^<]+)</Data>.*?<Data\s+Name="IpAddress">([^<]+)</Data>',
            r'<TimeCreated\s+SystemTime="([^"]+)".*?<EventID>(\d+)</EventID>.*?<Data\s+Name="IpAddress">([^<]+)</Data>.*?<Data\s+Name="TargetUserName">([^<]+)</Data>',
        ]

        for pattern in patterns:
            try:
                match = re.search(pattern, line, re.IGNORECASE | re.DOTALL)
                if match:
                    groups = match.groups()
                    if len(groups) >= 4:
                        time_str, event_id = groups[0], groups[1]
                        if len(groups) == 4:
                            username, ip = groups[2], groups[3]
                        else:
                            ip, username = groups[2], groups[3]

                        timestamp = self._parse_windows_timestamp(time_str, line)
                        if timestamp:
                            try:
                                event_id_int = int(event_id)
                                success = event_id_int == self.EVENT_ID_SUCCESS

                                return LogEntry(
                                    timestamp=timestamp,
                                    source_ip=ip,
                                    username=username,
                                    success=success,
                                    raw_line=line
                                )
                            except ValueError:
                                continue
            except Exception as e:
                print(f"警告: 解析日志行失败 - {str(e)}", file=sys.stderr)
                print(f"  行内容: {line[:100]}...", file=sys.stderr)
                continue

        return None

    def _parse_text_format(self, line: str) -> Optional[LogEntry]:
        patterns = [
            r'(\d{4}-\d{2}-\d{2}\s+\d{1,2}:\d{1,2}:\d{1,2}).*?EventID:\s*(\d+).*?TargetUserName:\s*(\S+).*?IpAddress:\s*(\d+\.\d+\.\d+\.\d+)',
            r'(\d{4}-\d{2}-\d{2}\s+\d{1,2}:\d{1,2}:\d{1,2}).*?EventID:\s*(\d+).*?IpAddress:\s*(\d+\.\d+\.\d+\.\d+).*?TargetUserName:\s*(\S+)',
        ]

        for pattern in patterns:
            try:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    groups = match.groups()
                    if len(groups) >= 4:
                        time_str, event_id = groups[0], groups[1]
                        if len(groups) == 4:
                            username, ip = groups[2], groups[3]
                        else:
                            ip, username = groups[2], groups[3]

                        try:
                            timestamp = datetime.strptime(time_str, '%Y-%m-%d %H:%M:%S')
                            event_id_int = int(event_id)
                            success = event_id_int == self.EVENT_ID_SUCCESS

                            return LogEntry(
                                timestamp=timestamp,
                                source_ip=ip,
                                username=username,
                                success=success,
                                raw_line=line
                            )
                        except ValueError as e:
                            print(f"警告: 时间戳解析失败 - {str(e)}", file=sys.stderr)
                            print(f"  行内容: {line[:100]}...", file=sys.stderr)
                            continue
            except Exception as e:
                print(f"警告: 解析日志行失败 - {str(e)}", file=sys.stderr)
                print(f"  行内容: {line[:100]}...", file=sys.stderr)
                continue

        return None

    def _parse_windows_timestamp(self, time_str: str, raw_line: str = "") -> Optional[datetime]:
        formats = [
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%d %H:%M:%S',
            '%Y/%m/%d %H:%M:%S',
        ]

        for fmt in formats:
            try:
                return datetime.strptime(time_str, fmt)
            except ValueError:
                continue

        print(f"警告: 无法解析Windows时间戳格式: {time_str}", file=sys.stderr)
        if raw_line:
            print(f"  行内容: {raw_line[:100]}...", file=sys.stderr)
        return None


class LogParser:
    def __init__(self, log_format: str = 'linux'):
        self.log_format = log_format.lower()
        if self.log_format == 'linux':
            self.parser = LinuxAuthLogParser()
        elif self.log_format == 'windows':
            self.parser = WindowsSecurityLogParser()
        else:
            raise ValueError(f"不支持的日志格式: {log_format}")

    def parse_file(self, file_path: str) -> List[LogEntry]:
        entries = []
        skipped_count = 0

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        entry = self.parser.parse(line)
                        if entry:
                            entries.append(entry)
                    except Exception as e:
                        skipped_count += 1
                        print(f"警告: 第 {line_num} 行解析失败 - {str(e)}", file=sys.stderr)
                        print(f"  行内容: {line[:100].strip()}...", file=sys.stderr)

            if skipped_count > 0:
                print(f"警告: 共跳过 {skipped_count} 行无法解析的日志", file=sys.stderr)

        except FileNotFoundError:
            print(f"错误: 文件不存在: {file_path}", file=sys.stderr)
            raise
        except Exception as e:
            print(f"错误: 读取文件失败 - {str(e)}", file=sys.stderr)
            raise

        return entries

    def parse_lines(self, lines: List[str]) -> List[LogEntry]:
        entries = []
        for line in lines:
            try:
                entry = self.parser.parse(line)
                if entry:
                    entries.append(entry)
            except Exception as e:
                print(f"警告: 解析行失败 - {str(e)}", file=sys.stderr)
                continue

        return entries
