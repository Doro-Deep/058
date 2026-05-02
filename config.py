#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 配置管理模块
功能：管理系统配置、默认参数、用户自定义设置
"""

import os
import json
import yaml
from datetime import time


class ConfigManager:
    """
    配置管理器类
    负责加载、保存和管理系统配置
    """
    
    DEFAULT_CONFIG = {
        "network": {
            "interface": None,
            "subnet": None,
            "scan_interval": 60,
        },
        
        "traffic": {
            "capture_interval": 1,
            "stats_interval": 5,
            "unit": "KB",
            "speed_unit": "KB/s",
        },
        
        "anomaly": {
            "upload_threshold": 10 * 1024 * 1024,
            "download_threshold": 50 * 1024 * 1024,
            "consecutive_anomalies": 3,
            "auto_block": False,
        },
        
        "monitoring": {
            "enabled": True,
            "schedule": {
                "start_time": "00:00:00",
                "end_time": "23:59:59",
                "days": [0, 1, 2, 3, 4, 5, 6],
            }
        },
        
        "storage": {
            "database": "data/traffic_monitor.db",
            "retention_days": 30,
            "backup_enabled": True,
            "backup_interval": 86400,
        },
        
        "report": {
            "output_dir": "reports",
            "format": ["csv", "excel"],
            "chart_format": "png",
        },
        
        "permissions": {
            "admin_username": "admin",
            "admin_password_hash": None,
        },
        
        "logging": {
            "level": "INFO",
            "file": "logs/traffic_monitor.log",
            "max_size_mb": 10,
            "backup_count": 5,
        }
    }
    
    def __init__(self, config_file: str = "config.yaml"):
        self.config_file = config_file
        self.config = self.DEFAULT_CONFIG.copy()
        self._create_directories()
        self.load()
    
    def _create_directories(self):
        directories = ["data", "reports", "logs"]
        for directory in directories:
            if not os.path.exists(directory):
                os.makedirs(directory, exist_ok=True)
    
    def load(self):
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    if self.config_file.endswith('.yaml') or self.config_file.endswith('.yml'):
                        loaded_config = yaml.safe_load(f)
                    else:
                        loaded_config = json.load(f)
                    self._merge_config(self.config, loaded_config)
            except Exception as e:
                print(f"加载配置文件时出错: {e}，使用默认配置")
    
    def save(self):
        try:
            with open(self.config_file, 'w', encoding='utf-8') as f:
                if self.config_file.endswith('.yaml') or self.config_file.endswith('.yml'):
                    yaml.dump(self.config, f, default_flow_style=False, allow_unicode=True)
                else:
                    json.dump(self.config, f, indent=4, ensure_ascii=False)
        except Exception as e:
            print(f"保存配置文件时出错: {e}")
    
    def _merge_config(self, default: dict, loaded: dict):
        for key, value in loaded.items():
            if key in default and isinstance(default[key], dict) and isinstance(value, dict):
                self._merge_config(default[key], value)
            else:
                default[key] = value
    
    def get(self, key: str, default=None):
        keys = key.split('.')
        value = self.config
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value
    
    def set(self, key: str, value):
        keys = key.split('.')
        config = self.config
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        config[keys[-1]] = value
        self.save()
    
    def update(self, new_config: dict):
        self._merge_config(self.config, new_config)
        self.save()
    
    def reset(self):
        self.config = self.DEFAULT_CONFIG.copy()
        self.save()


_config_manager = None


def get_config() -> ConfigManager:
    global _config_manager
    if _config_manager is None:
        _config_manager = ConfigManager()
    return _config_manager
