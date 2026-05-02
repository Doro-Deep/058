#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 工具函数模块
功能：提供通用工具函数、单位转换、网络信息获取等
"""

import os
import re
import socket
import struct
import platform
import subprocess
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
import ipaddress

import psutil
import netifaces


def block_ip(ip_address: str) -> bool:
    """
    阻止指定IP地址的网络流量（添加防火墙规则）
    
    Args:
        ip_address: 要拦截的IP地址
    
    Returns:
        是否成功
    """
    system = platform.system()
    
    try:
        if system == "Windows":
            # Windows: 使用 netsh advfirewall 添加规则
            rule_name_in = f"TrafficMonitor_Block_In_{ip_address}"
            rule_name_out = f"TrafficMonitor_Block_Out_{ip_address}"
            
            # 先删除已存在的同名规则
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_in}"],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_out}"],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            
            # 添加入站阻止规则
            result_in = subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 f"name={rule_name_in}",
                 "dir=in",
                 f"remoteip={ip_address}",
                 "action=block"],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            
            # 添加出站阻止规则
            result_out = subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 f"name={rule_name_out}",
                 "dir=out",
                 f"remoteip={ip_address}",
                 "action=block"],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            
            return result_in.returncode == 0 and result_out.returncode == 0
            
        elif system == "Linux":
            # Linux: 使用 iptables 添加规则
            # 阻止来自该IP的流量（INPUT链）
            result1 = subprocess.run(
                ["iptables", "-C", "INPUT", "-s", ip_address, "-j", "DROP"],
                capture_output=True
            )
            if result1.returncode != 0:
                subprocess.run(
                    ["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"],
                    capture_output=True
                )
            
            # 阻止发往该IP的流量（OUTPUT链）
            result2 = subprocess.run(
                ["iptables", "-C", "OUTPUT", "-d", ip_address, "-j", "DROP"],
                capture_output=True
            )
            if result2.returncode != 0:
                subprocess.run(
                    ["iptables", "-A", "OUTPUT", "-d", ip_address, "-j", "DROP"],
                    capture_output=True
                )
            
            # 也使用 FORWARD 链（网关模式）
            result3 = subprocess.run(
                ["iptables", "-C", "FORWARD", "-s", ip_address, "-j", "DROP"],
                capture_output=True
            )
            if result3.returncode != 0:
                subprocess.run(
                    ["iptables", "-A", "FORWARD", "-s", ip_address, "-j", "DROP"],
                    capture_output=True
                )
            
            return True
            
        elif system == "Darwin":
            # macOS: 使用 pfctl (需要 sudo)
            print(f"[提示] macOS 拦截需要手动配置 pf 规则，已标记设备 {ip_address} 为拦截状态")
            return True
            
    except Exception as e:
        print(f"[警告] 执行网络拦截失败: {e}")
        return False
    
    return False


def unblock_ip(ip_address: str) -> bool:
    """
    解除对指定IP地址的网络拦截（删除防火墙规则）
    
    Args:
        ip_address: 要解除拦截的IP地址
    
    Returns:
        是否成功
    """
    system = platform.system()
    
    try:
        if system == "Windows":
            # Windows: 删除防火墙规则
            rule_name_in = f"TrafficMonitor_Block_In_{ip_address}"
            rule_name_out = f"TrafficMonitor_Block_Out_{ip_address}"
            
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_in}"],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_out}"],
                capture_output=True,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            
            return True
            
        elif system == "Linux":
            # Linux: 删除 iptables 规则
            subprocess.run(
                ["iptables", "-D", "INPUT", "-s", ip_address, "-j", "DROP"],
                capture_output=True
            )
            subprocess.run(
                ["iptables", "-D", "OUTPUT", "-d", ip_address, "-j", "DROP"],
                capture_output=True
            )
            subprocess.run(
                ["iptables", "-D", "FORWARD", "-s", ip_address, "-j", "DROP"],
                capture_output=True
            )
            
            return True
            
    except Exception as e:
        print(f"[警告] 解除网络拦截失败: {e}")
    
    return False


def get_network_interfaces() -> List[Dict]:
    """
    获取所有网络接口信息
    
    Returns:
        网络接口列表，每个接口包含名称、IP地址、MAC地址等信息
    """
    interfaces = []
    
    try:
        for iface_name in netifaces.interfaces():
            iface_info = {
                "name": iface_name,
                "ip_address": None,
                "netmask": None,
                "mac_address": None,
                "broadcast": None,
                "is_loopback": False,
                "is_up": False,
                "speed": 0,
            }
            
            addrs = netifaces.ifaddresses(iface_name)
            
            if netifaces.AF_INET in addrs:
                for addr in addrs[netifaces.AF_INET]:
                    iface_info["ip_address"] = addr.get("addr")
                    iface_info["netmask"] = addr.get("netmask")
                    iface_info["broadcast"] = addr.get("broadcast")
                    break
            
            if netifaces.AF_LINK in addrs:
                for addr in addrs[netifaces.AF_LINK]:
                    iface_info["mac_address"] = addr.get("addr")
                    break
            
            if iface_name.startswith('lo') or iface_name == 'Loopback':
                iface_info["is_loopback"] = True
            
            try:
                stats = psutil.net_if_stats()
                if iface_name in stats:
                    iface_info["is_up"] = stats[iface_name].isup
                    iface_info["speed"] = stats[iface_name].speed
            except Exception:
                pass
            
            if iface_info["ip_address"] and not iface_info["is_loopback"]:
                interfaces.append(iface_info)
                
    except Exception as e:
        print(f"获取网络接口时出错: {e}")
    
    return interfaces


def get_default_interface() -> Optional[Dict]:
    """
    获取默认网络接口（有互联网连接的接口）
    
    Returns:
        默认网络接口信息，如果没有则返回None
    """
    interfaces = get_network_interfaces()
    
    if not interfaces:
        return None
    
    for iface in interfaces:
        if iface["is_up"] and iface["ip_address"]:
            return iface
    
    return interfaces[0] if interfaces else None


def get_subnet(ip_address: str, netmask: str) -> str:
    """
    根据IP地址和子网掩码计算子网（CIDR格式）
    
    Args:
        ip_address: IP地址
        netmask: 子网掩码
    
    Returns:
        CIDR格式的子网，如 192.168.1.0/24
    """
    try:
        mask_octets = netmask.split('.')
        prefix_len = 0
        for octet in mask_octets:
            binary = bin(int(octet))[2:].zfill(8)
            prefix_len += binary.count('1')
        
        ip = struct.unpack('!I', socket.inet_aton(ip_address))[0]
        mask = struct.unpack('!I', socket.inet_aton(netmask))[0]
        network = ip & mask
        network_address = socket.inet_ntoa(struct.pack('!I', network))
        
        return f"{network_address}/{prefix_len}"
    except Exception:
        return f"{ip_address}/24"


def is_ip_in_subnet(ip_address: str, subnet: str) -> bool:
    """
    检查IP地址是否在指定子网中
    
    Args:
        ip_address: IP地址
        subnet: CIDR格式的子网
    
    Returns:
        是否在子网中
    """
    try:
        ip = ipaddress.ip_address(ip_address)
        net = ipaddress.ip_network(subnet, strict=False)
        return ip in net
    except Exception:
        return False


def get_mac_address(ip_address: str) -> Optional[str]:
    """
    通过ARP获取指定IP地址的MAC地址
    
    Args:
        ip_address: IP地址
    
    Returns:
        MAC地址，如果无法获取则返回None
    """
    system = platform.system()
    
    try:
        if system == "Windows":
            result = subprocess.run(
                ["arp", "-a", ip_address],
                capture_output=True,
                text=True,
                timeout=5
            )
            output = result.stdout
            
            mac_pattern = r'([0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}'
            match = re.search(mac_pattern, output)
            if match:
                return match.group().replace('-', ':').lower()
        
        else:
            result = subprocess.run(
                ["arp", "-n", ip_address],
                capture_output=True,
                text=True,
                timeout=5
            )
            output = result.stdout
            
            mac_pattern = r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}'
            match = re.search(mac_pattern, output)
            if match:
                return match.group().lower()
            
            try:
                result = subprocess.run(
                    ["arping", "-c", "1", "-w", "2", ip_address],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                output = result.stdout
                match = re.search(mac_pattern, output)
                if match:
                    return match.group().lower()
            except Exception:
                pass
                
    except Exception as e:
        pass
    
    return None


def format_bytes(bytes_size: int, unit: str = "auto") -> str:
    """
    格式化字节数为可读的字符串
    
    Args:
        bytes_size: 字节数
        unit: 目标单位，可选: auto, B, KB, MB, GB, TB
    
    Returns:
        格式化后的字符串，如 "10.5 MB"
    """
    if bytes_size < 0:
        bytes_size = 0
    
    units = ["B", "KB", "MB", "GB", "TB"]
    unit_map = {u: i for i, u in enumerate(units)}
    
    if unit == "auto":
        size = float(bytes_size)
        for u in units:
            if size < 1024.0 or u == units[-1]:
                return f"{size:.2f} {u}"
            size /= 1024.0
    else:
        target_index = unit_map.get(unit.upper(), 1)
        size = float(bytes_size) / (1024.0 ** target_index)
        return f"{size:.2f} {unit.upper()}"
    
    return f"{bytes_size} B"


def format_speed(bytes_per_second: int, unit: str = "auto") -> str:
    """
    格式化速度为可读的字符串
    
    Args:
        bytes_per_second: 每秒字节数
        unit: 目标单位，可选: auto, B/s, KB/s, MB/s, GB/s
    
    Returns:
        格式化后的字符串，如 "10.5 MB/s"
    """
    if bytes_per_second < 0:
        bytes_per_second = 0
    
    units = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"]
    unit_map = {u: i for i, u in enumerate(units)}
    
    if unit == "auto":
        speed = float(bytes_per_second)
        for u in units:
            if speed < 1024.0 or u == units[-1]:
                return f"{speed:.2f} {u}"
            speed /= 1024.0
    else:
        target_index = unit_map.get(unit.upper() + "/s", 1)
        speed = float(bytes_per_second) / (1024.0 ** target_index)
        return f"{speed:.2f} {unit.upper()}/s"
    
    return f"{bytes_per_second} B/s"


def parse_time(time_str: str) -> Optional[Tuple[int, int, int]]:
    """
    解析时间字符串为时分秒元组
    
    Args:
        time_str: 时间字符串，格式: "HH:MM:SS" 或 "HH:MM"
    
    Returns:
        (小时, 分钟, 秒) 元组，如果解析失败则返回None
    """
    try:
        parts = time_str.strip().split(':')
        
        if len(parts) == 2:
            hour = int(parts[0])
            minute = int(parts[1])
            second = 0
        elif len(parts) == 3:
            hour = int(parts[0])
            minute = int(parts[1])
            second = int(parts[2])
        else:
            return None
        
        if 0 <= hour < 24 and 0 <= minute < 60 and 0 <= second < 60:
            return (hour, minute, second)
        return None
        
    except Exception:
        return None


def is_time_in_range(current_time: datetime, start_time: str, end_time: str, 
                      valid_days: List[int] = None) -> bool:
    """
    检查当前时间是否在指定的时间范围内
    
    Args:
        current_time: 当前时间
        start_time: 开始时间，格式 "HH:MM:SS"
        end_time: 结束时间，格式 "HH:MM:SS"
        valid_days: 有效的星期几列表 (0=周一, 6=周日)，默认每天有效
    
    Returns:
        是否在时间范围内
    """
    if valid_days is None:
        valid_days = [0, 1, 2, 3, 4, 5, 6]
    
    current_weekday = current_time.weekday()
    if current_weekday not in valid_days:
        return False
    
    start = parse_time(start_time)
    end = parse_time(end_time)
    
    if not start or not end:
        return True
    
    start_h, start_m, start_s = start
    end_h, end_m, end_s = end
    
    current_h = current_time.hour
    current_m = current_time.minute
    current_s = current_time.second
    
    start_total = start_h * 3600 + start_m * 60 + start_s
    end_total = end_h * 3600 + end_m * 60 + end_s
    current_total = current_h * 3600 + current_m * 60 + current_s
    
    if start_total > end_total:
        return current_total >= start_total or current_total <= end_total
    else:
        return start_total <= current_total <= end_total


def get_timestamp() -> str:
    """
    获取当前时间戳字符串，格式为 ISO 格式
    
    Returns:
        时间戳字符串
    """
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ensure_directory(directory_path: str) -> bool:
    """
    确保目录存在，如果不存在则创建
    
    Args:
        directory_path: 目录路径
    
    Returns:
        是否成功
    """
    try:
        if not os.path.exists(directory_path):
            os.makedirs(directory_path, exist_ok=True)
        return True
    except Exception:
        return False


class Singleton(type):
    """
    单例模式元类
    使用方式: class MyClass(metaclass=Singleton):
    """
    _instances = {}
    
    def __call__(cls, *args, **kwargs):
        if cls not in cls._instances:
            cls._instances[cls] = super().__call__(*args, **kwargs)
        return cls._instances[cls]
