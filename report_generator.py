import json
from datetime import datetime
from typing import Dict, Any, List


class ReportGenerator:
    def __init__(self):
        pass

    def generate_report(
        self,
        analysis_result: Dict[str, Any],
        log_format: str,
        threshold: int,
        time_window: int
    ) -> Dict[str, Any]:
        report = {
            "report_time": datetime.now().isoformat(),
            "analysis_config": {
                "log_format": log_format,
                "threshold": threshold,
                "time_window_seconds": time_window,
                "time_window_human_readable": self._format_time_window(time_window)
            },
            "summary": analysis_result.get("summary", {}),
            "attack_ips": self._format_attack_ips(analysis_result),
            "ip_statistics": self._format_ip_statistics(analysis_result),
            "targeted_users": analysis_result.get("targeted_users", {}),
            "timeline": analysis_result.get("timeline", []),
            "recommendations": self._generate_recommendations(analysis_result)
        }

        return report

    def _format_time_window(self, seconds: int) -> str:
        if seconds < 60:
            return f"{seconds}秒"
        elif seconds < 3600:
            return f"{seconds // 60}分钟"
        elif seconds < 86400:
            return f"{seconds // 3600}小时"
        else:
            return f"{seconds // 86400}天"

    def _format_attack_ips(self, analysis_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        attack_ips = analysis_result.get("attack_ips", [])
        ip_stats = analysis_result.get("ip_stats", {})

        formatted_ips = []
        for ip in attack_ips:
            stats = ip_stats.get(ip, {})
            formatted_ips.append({
                "ip": ip,
                "failed_attempts": stats.get("failed_attempts", 0),
                "successful_attempts": stats.get("successful_attempts", 0),
                "total_attempts": stats.get("total_attempts", 0),
                "usernames_tried": stats.get("usernames", []),
                "first_seen": stats.get("first_seen"),
                "last_seen": stats.get("last_seen")
            })

        formatted_ips.sort(key=lambda x: x["failed_attempts"], reverse=True)
        return formatted_ips

    def _format_ip_statistics(self, analysis_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        ip_stats = analysis_result.get("ip_stats", {})
        attack_ips = set(analysis_result.get("attack_ips", []))

        formatted_stats = []
        for ip, stats in ip_stats.items():
            formatted_stats.append({
                "ip": ip,
                "is_attack_ip": ip in attack_ips,
                "failed_attempts": stats.get("failed_attempts", 0),
                "successful_attempts": stats.get("successful_attempts", 0),
                "total_attempts": stats.get("total_attempts", 0),
                "usernames_tried": stats.get("usernames", [])
            })

        formatted_stats.sort(key=lambda x: x["failed_attempts"], reverse=True)
        return formatted_stats

    def _generate_recommendations(self, analysis_result: Dict[str, Any]) -> List[str]:
        recommendations = []
        attack_ips = analysis_result.get("attack_ips", [])
        targeted_users = analysis_result.get("targeted_users", {})
        summary = analysis_result.get("summary", {})

        if attack_ips:
            recommendations.append(
                f"检测到 {len(attack_ips)} 个攻击源IP，建议立即在防火墙中阻止这些IP地址。"
            )
            recommendations.append(
                f"攻击IP列表: {', '.join(attack_ips)}"
            )

        if targeted_users:
            top_users = list(targeted_users.keys())[:5]
            recommendations.append(
                f"以下账户受到频繁攻击: {', '.join(top_users)}。建议检查这些账户的安全性。"
            )

        failed_count = summary.get("failed_attempts", 0)
        if failed_count > 0:
            recommendations.append(
                f"共记录 {failed_count} 次登录失败尝试。建议 review 所有失败登录事件。"
            )

        if not attack_ips and failed_count > 0:
            recommendations.append(
                "虽然检测到登录失败，但未达到暴力破解阈值。请持续监控。"
            )

        if not recommendations:
            recommendations.append("未检测到异常登录活动，系统安全状态良好。")

        return recommendations

    def write_json_report(self, report: Dict[str, Any], file_path: str) -> None:
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    def print_console_report(self, report: Dict[str, Any]) -> None:
        print("=" * 80)
        print("暴力破解攻击检测报告")
        print("=" * 80)
        print()

        print("报告生成时间:", report.get("report_time", "未知"))
        print()

        config = report.get("analysis_config", {})
        print("分析配置:")
        print(f"  日志格式: {config.get('log_format', '未知')}")
        print(f"  失败次数阈值: {config.get('threshold', '未知')}")
        print(f"  时间窗口: {config.get('time_window_human_readable', '未知')}")
        print()

        summary = report.get("summary", {})
        print("分析摘要:")
        print(f"  总日志条目数: {summary.get('total_entries', 0)}")
        print(f"  失败尝试次数: {summary.get('failed_attempts', 0)}")
        print(f"  成功尝试次数: {summary.get('successful_attempts', 0)}")
        print(f"  检测到的攻击IP数: {summary.get('attack_ips_count', 0)}")
        print()

        attack_ips = report.get("attack_ips", [])
        if attack_ips:
            print("⚠️  检测到的攻击源IP:")
            for ip_info in attack_ips:
                print(f"  {ip_info['ip']}:")
                print(f"    失败尝试: {ip_info['failed_attempts']} 次")
                print(f"    尝试的用户名: {ip_info['usernames_tried']}")
                print(f"    首次出现: {ip_info['first_seen']}")
                print(f"    最后出现: {ip_info['last_seen']}")
            print()

        targeted_users = report.get("targeted_users", {})
        if targeted_users:
            print("🎯 受攻击的账户 (按失败次数排序):")
            for username, stats in list(targeted_users.items())[:10]:
                print(f"  {username}: {stats['failed_attempts']} 次失败尝试 (来自 {len(stats['source_ips'])} 个IP)")
            print()

        timeline = report.get("timeline", [])
        if timeline:
            print("📊 时间轴趋势:")
            for bucket in timeline:
                start = bucket.get("bucket_start", "")[:19]
                failed = bucket.get("failed_attempts", 0)
                success = bucket.get("successful_attempts", 0)
                unique_ips = bucket.get("unique_ips", 0)
                print(f"  {start}: 失败={failed}, 成功={success}, 唯一IP={unique_ips}")
            print()

        recommendations = report.get("recommendations", [])
        if recommendations:
            print("💡 安全建议:")
            for i, rec in enumerate(recommendations, 1):
                print(f"  {i}. {rec}")
            print()

        print("=" * 80)
