#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 设备管理模块
功能：识别和管理局域网设备，设备发现、设备信息存储
"""

import threading
import time
from datetime import datetime
from typing import Dict, List, Optional, Set
from collections import OrderedDict

from utils import Singleton, get_mac_address, is_ip_in_subnet, block_ip, unblock_ip
from config import get_config
from traffic_capture import PacketInfo


class DeviceInfo:
    """
    设备信息类
    存储单个设备的所有信息
    """
    
    def __init__(self, ip_address: str = "", mac_address: str = ""):
        # 基本标识
        self.ip_address: str = ip_address
        self.mac_address: str = mac_address.lower()
        
        # 设备名称（可选）
        self.name: str = ""
        self.hostname: str = ""
        
        # 流量统计
        self.total_upload_bytes: int = 0
        self.total_download_bytes: int = 0
        self.session_upload_bytes: int = 0
        self.session_download_bytes: int = 0
        self.current_upload_speed: int = 0
        self.current_download_speed: int = 0
        
        # 速度历史（用于计算实时速度）
        self._upload_history: List[tuple] = []  # (timestamp, bytes)
        self._download_history: List[tuple] = []
        
        # 状态信息
        self.first_seen: datetime = datetime.now()
        self.last_seen: datetime = datetime.now()
        self.is_online: bool = True
        self.is_blocked: bool = False
        self.is_whitelisted: bool = False
        
        # 异常信息
        self.anomaly_count: int = 0
        self.consecutive_anomalies: int = 0
        self.last_anomaly_time: Optional[datetime] = None
        self.anomaly_reasons: List[str] = []
        
        # 自定义标签
        self.tags: Set[str] = set()
        
        # 备注
        self.notes: str = ""
    
    def add_traffic(self, bytes_size: int, is_upload: bool):
        """
        添加流量记录
        
        Args:
            bytes_size: 流量大小（字节）
            is_upload: 是否为上传流量
        """
        now = datetime.now()
        
        if is_upload:
            self.total_upload_bytes += bytes_size
            self.session_upload_bytes += bytes_size
            self._upload_history.append((now.timestamp(), bytes_size))
        else:
            self.total_download_bytes += bytes_size
            self.session_download_bytes += bytes_size
            self._download_history.append((now.timestamp(), bytes_size))
        
        self.last_seen = now
        self.is_online = True
    
    def calculate_speed(self, window_seconds: int = 5) -> tuple:
        """
        计算实时上传下载速度
        
        Args:
            window_seconds: 计算窗口（秒）
        
        Returns:
            (upload_speed, download_speed) 字节/秒
        """
        now = datetime.now().timestamp()
        cutoff = now - window_seconds
        
        # 计算上传速度
        upload_bytes = 0
        new_upload_history = []
        for ts, b in self._upload_history:
            if ts >= cutoff:
                upload_bytes += b
                new_upload_history.append((ts, b))
        self._upload_history = new_upload_history
        
        # 计算下载速度
        download_bytes = 0
        new_download_history = []
        for ts, b in self._download_history:
            if ts >= cutoff:
                download_bytes += b
                new_download_history.append((ts, b))
        self._download_history = new_download_history
        
        # 计算速度
        self.current_upload_speed = int(upload_bytes / window_seconds)
        self.current_download_speed = int(download_bytes / window_seconds)
        
        return (self.current_upload_speed, self.current_download_speed)
    
    def reset_session_stats(self):
        """
        重置会话统计
        """
        self.session_upload_bytes = 0
        self.session_download_bytes = 0
        self._upload_history.clear()
        self._download_history.clear()
    
    def record_anomaly(self, reason: str = ""):
        """
        记录异常
        
        Args:
            reason: 异常原因
        """
        self.anomaly_count += 1
        self.consecutive_anomalies += 1
        self.last_anomaly_time = datetime.now()
        if reason:
            self.anomaly_reasons.append(f"{get_timestamp()}: {reason}")
            # 只保留最近100条异常记录
            if len(self.anomaly_reasons) > 100:
                self.anomaly_reasons = self.anomaly_reasons[-100:]
    
    def clear_anomaly_status(self):
        """
        清除连续异常状态
        """
        self.consecutive_anomalies = 0
    
    def to_dict(self) -> Dict:
        """
        转换为字典格式
        
        Returns:
            设备信息字典
        """
        return {
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "name": self.name,
            "hostname": self.hostname,
            "total_upload_bytes": self.total_upload_bytes,
            "total_download_bytes": self.total_download_bytes,
            "session_upload_bytes": self.session_upload_bytes,
            "session_download_bytes": self.session_download_bytes,
            "current_upload_speed": self.current_upload_speed,
            "current_download_speed": self.current_download_speed,
            "first_seen": self.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
            "last_seen": self.last_seen.strftime("%Y-%m-%d %H:%M:%S"),
            "is_online": self.is_online,
            "is_blocked": self.is_blocked,
            "is_whitelisted": self.is_whitelisted,
            "anomaly_count": self.anomaly_count,
            "consecutive_anomalies": self.consecutive_anomalies,
            "tags": list(self.tags),
            "notes": self.notes
        }


class DeviceManager(metaclass=Singleton):
    """
    设备管理器类（单例模式）
    负责管理所有设备的发现、跟踪和状态维护
    """
    
    def __init__(self):
        self.config = get_config()
        
        # 设备存储 - 使用MAC地址作为主键
        self._devices_by_mac: Dict[str, DeviceInfo] = {}
        self._devices_by_ip: Dict[str, DeviceInfo] = {}
        
        # 锁定机制
        self._lock: threading.RLock = threading.RLock()
        
        # 子网信息
        self._subnet: str = self.config.get("network.subnet", "192.168.1.0/24")
        
        # 清理设置
        self._offline_timeout: int = 300  # 5分钟无活动标记为离线
    
    def update_subnet(self, subnet: str):
        """
        更新子网
        
        Args:
            subnet: CIDR格式的子网
        """
        self._subnet = subnet
    
    def _get_or_create_device(self, ip_address: str, mac_address: str) -> DeviceInfo:
        """
        获取或创建设备
        
        Args:
            ip_address: IP地址
            mac_address: MAC地址
        
        Returns:
            DeviceInfo 实例
        """
        with self._lock:
            # 标准化MAC地址
            mac_address = mac_address.lower()
            
            # 优先通过MAC查找
            if mac_address and mac_address in self._devices_by_mac:
                device = self._devices_by_mac[mac_address]
                # 更新IP（如果IP改变）
                if device.ip_address != ip_address:
                    # 从旧IP索引中移除
                    if device.ip_address in self._devices_by_ip:
                        del self._devices_by_ip[device.ip_address]
                    device.ip_address = ip_address
                    self._devices_by_ip[ip_address] = device
                return device
            
            # 通过IP查找
            if ip_address in self._devices_by_ip:
                device = self._devices_by_ip[ip_address]
                # 更新MAC（如果MAC改变，需要重新索引）
                if device.mac_address and device.mac_address != mac_address:
                    if device.mac_address in self._devices_by_mac:
                        del self._devices_by_mac[device.mac_address]
                device.mac_address = mac_address
                if mac_address:
                    self._devices_by_mac[mac_address] = device
                return device
            
            # 创建新设备
            device = DeviceInfo(ip_address=ip_address, mac_address=mac_address)
            
            if mac_address:
                self._devices_by_mac[mac_address] = device
            if ip_address:
                self._devices_by_ip[ip_address] = device
            
            return device
    
    def process_packet(self, packet_info: PacketInfo):
        """
        处理数据包，更新设备信息
        
        Args:
            packet_info: 数据包信息
        """
        # 处理源设备（上传）
        if packet_info.src_ip and packet_info.is_upload:
            src_mac = packet_info.src_mac or ""
            if is_ip_in_subnet(packet_info.src_ip, self._subnet) or packet_info.is_upload:
                device = self._get_or_create_device(packet_info.src_ip, src_mac)
                device.add_traffic(packet_info.packet_size, is_upload=True)
        
        # 处理目标设备（下载）
        if packet_info.dst_ip and packet_info.is_download:
            dst_mac = packet_info.dst_mac or ""
            if is_ip_in_subnet(packet_info.dst_ip, self._subnet) or packet_info.is_download:
                device = self._get_or_create_device(packet_info.dst_ip, dst_mac)
                device.add_traffic(packet_info.packet_size, is_upload=False)
    
    def get_device_by_ip(self, ip_address: str) -> Optional[DeviceInfo]:
        """
        通过IP地址获取设备
        
        Args:
            ip_address: IP地址
        
        Returns:
            DeviceInfo 或 None
        """
        with self._lock:
            return self._devices_by_ip.get(ip_address)
    
    def get_device_by_mac(self, mac_address: str) -> Optional[DeviceInfo]:
        """
        通过MAC地址获取设备
        
        Args:
            mac_address: MAC地址
        
        Returns:
            DeviceInfo 或 None
        """
        with self._lock:
            return self._devices_by_mac.get(mac_address.lower())
    
    def get_all_devices(self) -> List[DeviceInfo]:
        """
        获取所有设备
        
        Returns:
            DeviceInfo 列表
        """
        with self._lock:
            return list(self._devices_by_mac.values())
    
    def get_online_devices(self) -> List[DeviceInfo]:
        """
        获取所有在线设备
        
        Returns:
            DeviceInfo 列表
        """
        with self._lock:
            return [d for d in self._devices_by_mac.values() if d.is_online]
    
    def get_blocked_devices(self) -> List[DeviceInfo]:
        """
        获取所有被拦截的设备
        
        Returns:
            DeviceInfo 列表
        """
        with self._lock:
            return [d for d in self._devices_by_mac.values() if d.is_blocked]
    
    def update_device_status(self):
        """
        更新设备状态（检查离线设备）
        """
        with self._lock:
            now = datetime.now()
            for device in self._devices_by_mac.values():
                # 计算速度
                device.calculate_speed()
                
                # 检查离线状态
                seconds_since_last_seen = (now - device.last_seen).total_seconds()
                if seconds_since_last_seen > self._offline_timeout:
                    device.is_online = False
    
    def block_device(self, identifier: str) -> bool:
        """
        拦截设备（同时添加防火墙规则）
        
        Args:
            identifier: IP地址或MAC地址
        
        Returns:
            是否成功
        """
        with self._lock:
            device = self._devices_by_ip.get(identifier)
            if not device:
                device = self._devices_by_mac.get(identifier.lower())
            
            if device:
                # 如果已经被拦截，直接返回
                if device.is_blocked:
                    return True
                
                # 执行真正的网络拦截
                if device.ip_address:
                    network_blocked = block_ip(device.ip_address)
                else:
                    network_blocked = False
                
                device.is_blocked = True
                
                if network_blocked:
                    print(f"[网络拦截] 已添加防火墙规则阻止设备: {device.ip_address}")
                
                return True
            return False
    
    def unblock_device(self, identifier: str) -> bool:
        """
        取消拦截设备（同时删除防火墙规则）
        
        Args:
            identifier: IP地址或MAC地址
        
        Returns:
            是否成功
        """
        with self._lock:
            device = self._devices_by_ip.get(identifier)
            if not device:
                device = self._devices_by_mac.get(identifier.lower())
            
            if device:
                # 如果没有被拦截，直接返回
                if not device.is_blocked:
                    return True
                
                # 解除网络拦截
                if device.ip_address:
                    network_unblocked = unblock_ip(device.ip_address)
                else:
                    network_unblocked = False
                
                device.is_blocked = False
                device.clear_anomaly_status()
                
                if network_unblocked:
                    print(f"[网络拦截] 已删除防火墙规则，解除设备拦截: {device.ip_address}")
                
                return True
            return False
    
    def whitelist_device(self, identifier: str) -> bool:
        """
        将设备加入白名单
        
        Args:
            identifier: IP地址或MAC地址
        
        Returns:
            是否成功
        """
        with self._lock:
            device = self._devices_by_ip.get(identifier)
            if not device:
                device = self._devices_by_mac.get(identifier.lower())
            
            if device:
                device.is_whitelisted = True
                return True
            return False
    
    def remove_from_whitelist(self, identifier: str) -> bool:
        """
        从白名单移除设备
        
        Args:
            identifier: IP地址或MAC地址
        
        Returns:
            是否成功
        """
        with self._lock:
            device = self._devices_by_ip.get(identifier)
            if not device:
                device = self._devices_by_mac.get(identifier.lower())
            
            if device:
                device.is_whitelisted = False
                return True
            return False
    
    def set_device_name(self, identifier: str, name: str) -> bool:
        """
        设置设备名称
        
        Args:
            identifier: IP地址或MAC地址
            name: 设备名称
        
        Returns:
            是否成功
        """
        with self._lock:
            device = self._devices_by_ip.get(identifier)
            if not device:
                device = self._devices_by_mac.get(identifier.lower())
            
            if device:
                device.name = name
                return True
            return False
    
    def add_device_tag(self, identifier: str, tag: str) -> bool:
        """
        添加设备标签
        
        Args:
            identifier: IP地址或MAC地址
            tag: 标签
        
        Returns:
            是否成功
        """
        with self._lock:
            device = self._devices_by_ip.get(identifier)
            if not device:
                device = self._devices_by_mac.get(identifier.lower())
            
            if device:
                device.tags.add(tag)
                return True
            return False
    
    def reset_all_session_stats(self):
        """
        重置所有设备的会话统计
        """
        with self._lock:
            for device in self._devices_by_mac.values():
                device.reset_session_stats()
    
    def get_stats(self) -> Dict:
        """
        获取设备管理器统计信息
        
        Returns:
            统计信息字典
        """
        with self._lock:
            total_devices = len(self._devices_by_mac)
            online_devices = sum(1 for d in self._devices_by_mac.values() if d.is_online)
            blocked_devices = sum(1 for d in self._devices_by_mac.values() if d.is_blocked)
            whitelisted_devices = sum(1 for d in self._devices_by_mac.values() if d.is_whitelisted)
            
            total_upload = sum(d.total_upload_bytes for d in self._devices_by_mac.values())
            total_download = sum(d.total_download_bytes for d in self._devices_by_mac.values())
            session_upload = sum(d.session_upload_bytes for d in self._devices_by_mac.values())
            session_download = sum(d.session_download_bytes for d in self._devices_by_mac.values())
            
            return {
                "total_devices": total_devices,
                "online_devices": online_devices,
                "blocked_devices": blocked_devices,
                "whitelisted_devices": whitelisted_devices,
                "total_upload_bytes": total_upload,
                "total_download_bytes": total_download,
                "session_upload_bytes": session_upload,
                "session_download_bytes": session_download,
                "subnet": self._subnet
            }


_device_manager_instance = None


def get_device_manager() -> DeviceManager:
    """
    获取全局设备管理器实例
    
    Returns:
        DeviceManager 实例
    """
    global _device_manager_instance
    if _device_manager_instance is None:
        _device_manager_instance = DeviceManager()
    return _device_manager_instance


def get_timestamp() -> str:
    """获取时间戳字符串"""
    from datetime import datetime
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
