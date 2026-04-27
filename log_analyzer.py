#!/usr/bin/env python3
import sys
import os

from config_loader import ConfigLoader
from log_parser import LogParser
from attack_detector import AttackDetector
from report_generator import ReportGenerator
from verifier import Verifier


def validate_params(threshold: int, time_window: int) -> bool:
    valid = True

    if threshold < 1:
        print(f"错误: threshold 必须至少为 1，当前值: {threshold}", file=sys.stderr)
        valid = False

    if time_window < 1:
        print(f"错误: time_window 必须至少为 1 秒，当前值: {time_window}", file=sys.stderr)
        valid = False

    return valid


def main():
    config_loader = ConfigLoader()

    if len(sys.argv) == 1 or '-h' in sys.argv or '--help' in sys.argv:
        config_loader.print_help()
        return

    config = config_loader.get_config()

    threshold = config.get('threshold', 5)
    time_window = config.get('time_window', 3600)

    if not validate_params(threshold, time_window):
        sys.exit(1)

    if config.get('verify'):
        run_verification(config)
    else:
        run_analysis(config)


def run_analysis(config: dict):
    log_file = config.get('log_file', '')

    if not log_file or not os.path.exists(log_file):
        print(f"错误: 日志文件不存在: {log_file}")
        print("请使用 --log-file 参数指定有效的日志文件路径")
        sys.exit(1)

    log_format = config.get('log_format', 'linux')
    threshold = config.get('threshold', 5)
    time_window = config.get('time_window', 3600)
    report_path = config.get('report_path', './attack-report.json')

    print(f"正在分析日志文件: {log_file}")
    print(f"日志格式: {log_format}")
    print(f"失败次数阈值: {threshold}")
    print(f"时间窗口: {time_window}秒")
    print()

    parser = LogParser(log_format=log_format)
    entries = parser.parse_file(log_file)

    if not entries:
        print("警告: 未能解析任何有效的登录事件")
        return

    print(f"成功解析 {len(entries)} 条登录事件")
    print()

    detector = AttackDetector(threshold=threshold, time_window=time_window)
    analysis_result = detector.detect(entries)

    report_generator = ReportGenerator()
    report = report_generator.generate_report(
        analysis_result=analysis_result,
        log_format=log_format,
        threshold=threshold,
        time_window=time_window
    )

    report_generator.print_console_report(report)

    report_generator.write_json_report(report, report_path)
    print(f"\n报告已保存到: {report_path}")


def run_verification(config: dict):
    attack_ips = config.get('attack_ips', [])
    synth_log_path = config.get('synth_log_path', './synthetic.log')
    log_format = config.get('log_format', 'linux')
    threshold = config.get('threshold', 5)
    time_window = config.get('time_window', 3600)
    report_path = config.get('report_path', './verification-report.json')

    if not attack_ips:
        attack_ips = ["192.168.1.100", "10.0.0.50"]
        print(f"使用默认攻击IP: {attack_ips}")

    print("=" * 80)
    print("开始验证流程")
    print("=" * 80)
    print()

    print("配置参数:")
    print(f"  日志格式: {log_format}")
    print(f"  失败次数阈值: {threshold}")
    print(f"  时间窗口: {time_window}秒")
    print(f"  预设攻击IP: {attack_ips}")
    print(f"  合成日志路径: {synth_log_path}")
    print()

    verifier = Verifier(
        log_format=log_format,
        threshold=threshold,
        time_window=time_window
    )

    print("正在生成合成日志...")
    print()

    verification_result = verifier.run_verification(
        attack_ips=attack_ips,
        synth_log_path=synth_log_path,
        num_normal_entries=50,
        num_attack_entries=100,
        attack_intensity=max(threshold + 5, 10)
    )

    verifier.print_verification_report(verification_result)

    verifier.write_verification_report(verification_result, report_path)
    print(f"\n验证报告已保存到: {report_path}")

    success = verification_result.get('success', False)
    if success:
        print("\n✅ 验证通过! 工具能够准确检测所有预设的攻击IP。")
        sys.exit(0)
    else:
        print("\n❌ 验证失败! 工具未能准确检测所有预设的攻击IP。")
        sys.exit(1)


if __name__ == '__main__':
    main()
