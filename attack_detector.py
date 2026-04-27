from datetime import datetime, timedelta
from typing import List, Dict, Any, Set
from collections import defaultdict

from log_parser import LogEntry


class AttackDetector:
    def __init__(self, threshold: int = 5, time_window: int = 3600):
        self.threshold = threshold
        self.time_window = timedelta(seconds=time_window)

    def detect(self, entries: List[LogEntry]) -> Dict[str, Any]:
        if not entries:
            return {
                "attack_ips": [],
                "ip_stats": {},
                "timeline": [],
                "targeted_users": {},
                "summary": {
                    "total_entries": 0,
                    "failed_attempts": 0,
                    "successful_attempts": 0,
                    "attack_ips_count": 0
                }
            }

        sorted_entries = sorted(entries, key=lambda e: e.timestamp)

        failed_entries = [e for e in sorted_entries if not e.success]
        successful_entries = [e for e in sorted_entries if e.success]

        ip_stats = self._aggregate_by_ip(sorted_entries)
        attack_ips = self._identify_attack_ips(failed_entries)
        timeline = self._generate_timeline(sorted_entries)

        targeted_users = self._identify_targeted_users(failed_entries, attack_ips)

        return {
            "attack_ips": list(attack_ips),
            "ip_stats": ip_stats,
            "timeline": timeline,
            "targeted_users": targeted_users,
            "summary": {
                "total_entries": len(sorted_entries),
                "failed_attempts": len(failed_entries),
                "successful_attempts": len(successful_entries),
                "attack_ips_count": len(attack_ips)
            }
        }

    def _aggregate_by_ip(self, entries: List[LogEntry]) -> Dict[str, Dict[str, Any]]:
        ip_stats = defaultdict(lambda: {
            "failed_attempts": 0,
            "successful_attempts": 0,
            "usernames": set(),
            "first_seen": None,
            "last_seen": None
        })

        for entry in entries:
            ip = entry.source_ip
            stats = ip_stats[ip]

            if entry.success:
                stats["successful_attempts"] += 1
            else:
                stats["failed_attempts"] += 1

            stats["usernames"].add(entry.username)

            if stats["first_seen"] is None or entry.timestamp < stats["first_seen"]:
                stats["first_seen"] = entry.timestamp

            if stats["last_seen"] is None or entry.timestamp > stats["last_seen"]:
                stats["last_seen"] = entry.timestamp

        result = {}
        for ip, stats in ip_stats.items():
            result[ip] = {
                "failed_attempts": stats["failed_attempts"],
                "successful_attempts": stats["successful_attempts"],
                "total_attempts": stats["failed_attempts"] + stats["successful_attempts"],
                "usernames": list(stats["usernames"]),
                "first_seen": stats["first_seen"].isoformat() if stats["first_seen"] else None,
                "last_seen": stats["last_seen"].isoformat() if stats["last_seen"] else None
            }

        return result

    def _identify_attack_ips(self, failed_entries: List[LogEntry]) -> Set[str]:
        if not failed_entries:
            return set()

        attack_ips = set()
        ip_failed_times = defaultdict(list)

        for entry in failed_entries:
            ip_failed_times[entry.source_ip].append(entry.timestamp)

        for ip, times in ip_failed_times.items():
            times_sorted = sorted(times)

            for i, current_time in enumerate(times_sorted):
                window_end = current_time + self.time_window
                count_in_window = 1

                for j in range(i + 1, len(times_sorted)):
                    if times_sorted[j] <= window_end:
                        count_in_window += 1
                    else:
                        break

                if count_in_window >= self.threshold:
                    attack_ips.add(ip)
                    break

        return attack_ips

    def _identify_targeted_users(self, failed_entries: List[LogEntry], attack_ips: Set[str]) -> Dict[str, Dict[str, Any]]:
        user_stats = defaultdict(lambda: {
            "failed_attempts": 0,
            "attack_ips": set()
        })

        for entry in failed_entries:
            if entry.source_ip in attack_ips:
                stats = user_stats[entry.username]
                stats["failed_attempts"] += 1
                stats["attack_ips"].add(entry.source_ip)

        result = {}
        for username, stats in user_stats.items():
            result[username] = {
                "failed_attempts": stats["failed_attempts"],
                "attack_ips": list(stats["attack_ips"])
            }

        return dict(sorted(
            result.items(),
            key=lambda x: x[1]["failed_attempts"],
            reverse=True
        ))

    def _generate_timeline(self, entries: List[LogEntry]) -> List[Dict[str, Any]]:
        if not entries:
            return []

        sorted_entries = sorted(entries, key=lambda e: e.timestamp)
        start_time = sorted_entries[0].timestamp
        end_time = sorted_entries[-1].timestamp

        total_duration = (end_time - start_time).total_seconds()

        bucket_size = self._calculate_dynamic_bucket_size(total_duration)

        timeline = []
        current_bucket_start = start_time

        while current_bucket_start <= end_time:
            bucket_end = current_bucket_start + bucket_size

            bucket_entries = [
                e for e in sorted_entries
                if current_bucket_start <= e.timestamp < bucket_end
            ]

            failed_count = sum(1 for e in bucket_entries if not e.success)
            success_count = sum(1 for e in bucket_entries if e.success)

            bucket_ips = set(e.source_ip for e in bucket_entries)

            timeline.append({
                "bucket_start": current_bucket_start.isoformat(),
                "bucket_end": bucket_end.isoformat(),
                "bucket_size_seconds": int(bucket_size.total_seconds()),
                "failed_attempts": failed_count,
                "successful_attempts": success_count,
                "unique_ips": len(bucket_ips)
            })

            current_bucket_start = bucket_end

        return timeline

    def _calculate_dynamic_bucket_size(self, total_duration: float) -> timedelta:
        if total_duration <= 0:
            return timedelta(seconds=60)

        if total_duration < 60:
            num_buckets = 5
        elif total_duration < 300:
            num_buckets = 10
        elif total_duration < 3600:
            num_buckets = 15
        elif total_duration < 86400:
            num_buckets = 20
        else:
            num_buckets = 24

        bucket_seconds = total_duration / num_buckets

        if bucket_seconds < 1:
            bucket_seconds = 1
        elif bucket_seconds < 60:
            bucket_seconds = max(1, round(bucket_seconds))
        elif bucket_seconds < 3600:
            bucket_seconds = round(bucket_seconds / 60) * 60
        elif bucket_seconds < 86400:
            bucket_seconds = round(bucket_seconds / 3600) * 3600
        else:
            bucket_seconds = round(bucket_seconds / 86400) * 86400

        return timedelta(seconds=int(bucket_seconds))
