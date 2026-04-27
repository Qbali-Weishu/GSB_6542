import json
import argparse
import os
from typing import Dict, Any, Optional


class ConfigLoader:
    DEFAULT_CONFIG_PATH = "./analysis-conf.json"

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path or self.DEFAULT_CONFIG_PATH
        self.config_schema = self._load_config_schema()
        self.args = None

    def _load_config_schema(self) -> Dict[str, Any]:
        if os.path.exists(self.config_path):
            with open(self.config_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        return {}

    def parse_args(self) -> argparse.Namespace:
        parser = argparse.ArgumentParser(
            description="登录日志分析工具 - 检测暴力破解攻击"
        )

        for key, value in self.config_schema.items():
            keyword = value.get('keyword', f'--{key}')
            desc = value.get('desc', '')
            default = value.get('default', '')

            if key == 'verify':
                parser.add_argument(
                    keyword,
                    action='store_true',
                    help=desc
                )
            else:
                parser.add_argument(
                    keyword,
                    type=str,
                    default=default,
                    help=f"{desc} (默认: {default})"
                )

        self.args = parser.parse_args()
        return self.args

    def get_config(self) -> Dict[str, Any]:
        if self.args is None:
            self.parse_args()

        config = {}
        for key in self.config_schema.keys():
            value = getattr(self.args, key.replace('-', '_'), None)

            if key == 'threshold':
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    value = 5
            elif key == 'time_window':
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    value = 3600
            elif key == 'attack_ips':
                if isinstance(value, str) and value:
                    value = [ip.strip() for ip in value.split(',')]
                else:
                    value = []

            config[key] = value

        return config

    def print_help(self):
        parser = argparse.ArgumentParser(
            description="登录日志分析工具 - 检测暴力破解攻击"
        )

        for key, value in self.config_schema.items():
            keyword = value.get('keyword', f'--{key}')
            desc = value.get('desc', '')
            default = value.get('default', '')

            if key == 'verify':
                parser.add_argument(
                    keyword,
                    action='store_true',
                    help=desc
                )
            else:
                parser.add_argument(
                    keyword,
                    type=str,
                    default=default,
                    help=f"{desc} (默认: {default})"
                )

        parser.print_help()
