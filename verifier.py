import json
import sys
from typing import List, Dict, Any, Set
from datetime import datetime

from log_parser import LogParser
from attack_detector import AttackDetector
from synthetic_log_generator import SyntheticLogGenerator


class Verifier:
    def __init__(
        self,
        log_format: str = "linux",
        threshold: int = 5,
        time_window: int = 3600
    ):
        self.log_format = log_format
        self.threshold = threshold
        self.time_window = time_window

    def run_verification(
        self,
        attack_ips: List[str],
        synth_log_path: str,
        num_normal_entries: int = 50,
        num_attack_entries: int = 100,
        attack_intensity: int = None
    ) -> Dict[str, Any]:
        if not attack_ips:
            print("错误: 未提供攻击IP列表", file=sys.stderr)
            return {
                "success": False,
                "error": "未提供攻击IP列表"
            }

        generator = SyntheticLogGenerator(
            attack_ips=attack_ips,
            log_format=self.log_format,
            time_window=self.time_window,
            threshold=self.threshold
        )

        log_lines, metadata = generator.generate(
            num_normal_entries=num_normal_entries,
            num_attack_entries=num_attack_entries,
            attack_intensity=attack_intensity
        )

        generator.write_log_file(synth_log_path, log_lines)

        actual_attack_entries = metadata.get('attack_entries', 0)
        attack_ips_count = len(attack_ips)
        avg_attempts_per_ip = actual_attack_entries // attack_ips_count if attack_ips_count > 0 else 0

        if avg_attempts_per_ip < self.threshold:
            print(f"警告: 平均每个攻击IP的尝试次数({avg_attempts_per_ip})低于阈值({self.threshold})", file=sys.stderr)

        parser = LogParser(log_format=self.log_format)
        entries = parser.parse_file(synth_log_path)

        if not entries:
            print("错误: 未能解析任何日志条目", file=sys.stderr)
            return {
                "success": False,
                "error": "未能解析任何日志条目",
                "metadata": metadata
            }

        print(f"成功解析 {len(entries)} 条日志条目")

        detector = AttackDetector(
            threshold=self.threshold,
            time_window=self.time_window
        )
        analysis_result = detector.detect(entries)

        detected_ips = set(analysis_result.get("attack_ips", []))
        expected_ips = set(attack_ips)

        verification_result = self._compare_results(
            detected_ips=detected_ips,
            expected_ips=expected_ips,
            metadata=metadata,
            analysis_result=analysis_result
        )

        return verification_result

    def _compare_results(
        self,
        detected_ips: Set[str],
        expected_ips: Set[str],
        metadata: Dict[str, Any],
        analysis_result: Dict[str, Any]
    ) -> Dict[str, Any]:
        true_positives = detected_ips & expected_ips
        false_positives = detected_ips - expected_ips
        false_negatives = expected_ips - detected_ips

        precision = 0.0
        if len(detected_ips) > 0:
            precision = len(true_positives) / len(detected_ips)

        recall = 0.0
        if len(expected_ips) > 0:
            recall = len(true_positives) / len(expected_ips)

        f1_score = 0.0
        if precision + recall > 0:
            f1_score = 2 * (precision * recall) / (precision + recall)

        accuracy = len(true_positives) == len(expected_ips) and len(false_positives) == 0

        attack_ip_details = {}
        for ip in expected_ips:
            ip_stats = analysis_result.get("ip_stats", {}).get(ip, {})
            attack_ip_details[ip] = {
                "detected": ip in detected_ips,
                "failed_attempts": ip_stats.get("failed_attempts", 0),
                "successful_attempts": ip_stats.get("successful_attempts", 0),
                "usernames_tried": ip_stats.get("usernames", []),
                "first_seen": ip_stats.get("first_seen"),
                "last_seen": ip_stats.get("last_seen")
            }

        return {
            "verification_time": datetime.now().isoformat(),
            "success": accuracy,
            "metrics": {
                "true_positives": list(true_positives),
                "false_positives": list(false_positives),
                "false_negatives": list(false_negatives),
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1_score, 4)
            },
            "expected_ips": list(expected_ips),
            "detected_ips": list(detected_ips),
            "attack_ip_details": attack_ip_details,
            "metadata": metadata,
            "analysis_summary": analysis_result.get("summary", {}),
            "timeline": analysis_result.get("timeline", []),
            "targeted_users": analysis_result.get("targeted_users", {})
        }

    def print_verification_report(self, result: Dict[str, Any]) -> None:
        print("=" * 80)
        print("暴力破解检测验证报告")
        print("=" * 80)
        print()

        if result.get("error"):
            print(f"验证失败: {result.get('error')}")
            return

        success = result.get("success", False)
        print(f"验证结果: {'✅ 通过' if success else '❌ 失败'}")
        print()

        metrics = result.get("metrics", {})
        print("检测指标:")
        print(f"  精确率 (Precision): {metrics.get('precision', 0):.4f}")
        print(f"  召回率 (Recall): {metrics.get('recall', 0):.4f}")
        print(f"  F1分数: {metrics.get('f1_score', 0):.4f}")
        print()

        print("IP检测详情:")
        true_positives = metrics.get("true_positives", [])
        false_positives = metrics.get("false_positives", [])
        false_negatives = metrics.get("false_negatives", [])

        print(f"  真阳性 (正确检测到的攻击IP): {true_positives}")
        if false_positives:
            print(f"  假阳性 (误报的正常IP): {false_positives}")
        if false_negatives:
            print(f"  假阴性 (漏检的攻击IP): {false_negatives}")
        print()

        attack_ip_details = result.get("attack_ip_details", {})
        print("攻击IP详细信息:")
        for ip, details in attack_ip_details.items():
            status = "✅ 已检测" if details.get("detected") else "❌ 未检测"
            print(f"  {ip}: {status}")
            print(f"    失败尝试次数: {details.get('failed_attempts', 0)}")
            print(f"    尝试的用户名: {details.get('usernames_tried', [])}")
        print()

        summary = result.get("analysis_summary", {})
        print("分析摘要:")
        print(f"  总日志条目数: {summary.get('total_entries', 0)}")
        print(f"  失败尝试次数: {summary.get('failed_attempts', 0)}")
        print(f"  成功尝试次数: {summary.get('successful_attempts', 0)}")
        print(f"  检测到的攻击IP数: {summary.get('attack_ips_count', 0)}")
        print()

        targeted_users = result.get("targeted_users", {})
        if targeted_users:
            print("受攻击的账户 (按失败次数排序 - 所有IP):")
            for username, stats in list(targeted_users.items())[:10]:
                print(f"  {username}: {stats['failed_attempts']} 次失败尝试 (来自 {len(stats['source_ips'])} 个IP)")
            print()

        timeline = result.get("timeline", [])
        if timeline:
            print("时间轴趋势 (动态桶大小):")
            for bucket in timeline[:10]:
                start = bucket.get("bucket_start", "")[:19]
                failed = bucket.get("failed_attempts", 0)
                success = bucket.get("successful_attempts", 0)
                bucket_size = bucket.get("bucket_size_seconds", 0)
                print(f"  {start} (桶大小: {bucket_size}秒): 失败={failed}, 成功={success}")
            if len(timeline) > 10:
                print(f"  ... 还有 {len(timeline) - 10} 个桶")
            print()

        metadata = result.get("metadata", {})
        print("合成日志元数据:")
        print(f"  预设攻击IP: {metadata.get('attack_ips', [])}")
        print(f"  正常IP: {metadata.get('normal_ips_used', [])}")
        print(f"  总条目数: {metadata.get('total_entries', 0)}")
        print(f"  阈值: {metadata.get('threshold', 'N/A')}")
        print(f"  时间窗口: {metadata.get('time_window_seconds', 'N/A')}秒")
        print(f"  配置时间范围: {metadata.get('configured_start_time', '')} 到 {metadata.get('configured_end_time', '')}")
        print(f"  实际时间范围: {metadata.get('start_time', '')} 到 {metadata.get('end_time', '')}")
        print()
        print("=" * 80)

    def write_verification_report(self, result: Dict[str, Any], file_path: str) -> None:
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
