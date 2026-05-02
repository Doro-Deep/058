#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 异常检测模块
功能：检测异常带宽占用、自定义流量阈值、异常行为拦截提醒
"""

import threading
import time
from datetime import datetime
from typing import Dict, List, Optional, Callable
from collections import defaultdict, deque

from utils import Singleton, is_time_in_range, block_ip, unblock_ip
from config import get_config
from device_manager import DeviceInfo, get_device_manager
from data_storage import get_data_storage


class AnomalyEvent:
    """
    异常事件类
    记录单个异常事件的详细信息
    """
    
    def __init__(self, device: DeviceInfo, anomaly_type: str, reason: str):
        self.timestamp: datetime = datetime.now()
        self.device_ip: str = device.ip_address
        self.device_mac: str = device.mac_address
        self.device_name: str = device.name
        
        self.anomaly_type: str = anomaly_type
        self.reason: str = reason
        
        self.upload_speed: int = device.current_upload_speed
        self.download_speed: int = device.current_download_speed
        self.upload_threshold: int = 0
        self.download_threshold: int = 0
        
        self.is_blocked: bool = False
        self.is_resolved: bool = False
        self.resolved_time: Optional[datetime] = None
        self.resolved_reason: str = ""
    
    def to_dict(self) -> Dict:
        """
        转换为字典格式
        
        Returns:
            异常事件字典
        """
        return {
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "device_ip": self.device_ip,
            "device_mac": self.device_mac,
            "device_name": self.device_name,
            "anomaly_type": self.anomaly_type,
            "reason": self.reason,
            "upload_speed": self.upload_speed,
            "download_speed": self.download_speed,
            "upload_threshold": self.upload_threshold,
            "download_threshold": self.download_threshold,
            "is_blocked": self.is_blocked,
            "is_resolved": self.is_resolved,
            "resolved_time": self.resolved_time.strftime("%Y-%m-%d %H:%M:%S") if self.resolved_time else None
        }


class AnomalyDetector(metaclass=Singleton):
    """
    异常检测器类（单例模式）
    负责检测流量异常、触发提醒、执行拦截
    """
    
    # 异常类型常量
    ANOMALY_UPLOAD_THRESHOLD = "upload_threshold_exceeded"
    ANOMALY_DOWNLOAD_THRESHOLD = "download_threshold_exceeded"
    ANOMALY_SUSPICIOUS_TRAFFIC = "suspicious_traffic"
    ANOMALY_BLOCKED_DEVICE_ACTIVE = "blocked_device_active"
    
    def __init__(self):
        self.config = get_config()
        self.device_manager = get_device_manager()
        
        # 阈值配置
        self.upload_threshold: int = self.config.get("anomaly.upload_threshold", 10 * 1024 * 1024)
        self.download_threshold: int = self.config.get("anomaly.download_threshold", 50 * 1024 * 1024)
        self.consecutive_anomalies: int = self.config.get("anomaly.consecutive_anomalies", 3)
        self.auto_block: bool = self.config.get("anomaly.auto_block", False)
        
        # 监控时段配置
        self.monitoring_enabled: bool = self.config.get("monitoring.enabled", True)
        self.start_time: str = self.config.get("monitoring.schedule.start_time", "00:00:00")
        self.end_time: str = self.config.get("monitoring.schedule.end_time", "23:59:59")
        self.valid_days: List[int] = self.config.get("monitoring.schedule.days", [0, 1, 2, 3, 4, 5, 6])
        
        # 异常事件存储
        self._anomaly_events: deque = deque(maxlen=1000)
        self._lock: threading.RLock = threading.RLock()
        
        # 回调函数
        self._alert_callbacks: Dict[str, Callable] = {}
        self._block_callbacks: Dict[str, Callable] = {}
        
        # 统计信息（注意：不要使用 start_time，避免与监控时段配置冲突）
        self.total_anomalies: int = 0
        self.total_blocks: int = 0
        self.detector_start_time: Optional[datetime] = None
        
        # 数据存储
        self.storage = get_data_storage()
    
    def register_alert_callback(self, name: str, callback: Callable):
        """
        注册异常提醒回调函数
        
        Args:
            name: 回调名称
            callback: 回调函数，接收 AnomalyEvent 参数
        """
        self._alert_callbacks[name] = callback
    
    def register_block_callback(self, name: str, callback: Callable):
        """
        注册拦截回调函数
        
        Args:
            name: 回调名称
            callback: 回调函数，接收 DeviceInfo 参数
        """
        self._block_callbacks[name] = callback
    
    def unregister_callback(self, name: str):
        """
        注销回调函数
        
        Args:
            name: 回调名称
        """
        if name in self._alert_callbacks:
            del self._alert_callbacks[name]
        if name in self._block_callbacks:
            del self._block_callbacks[name]
    
    def is_monitoring_active(self) -> bool:
        """
        检查当前是否在监控时段内
        
        Returns:
            是否在监控时段内
        """
        if not self.monitoring_enabled:
            return False
        
        now = datetime.now()
        return is_time_in_range(now, self.start_time, self.end_time, self.valid_days)
    
    def check_device(self, device: DeviceInfo) -> Optional[AnomalyEvent]:
        """
        检查设备是否存在异常
        
        Args:
            device: 设备信息
        
        Returns:
            AnomalyEvent 或 None（如果无异常）
        """
        # 白名单设备跳过检测
        if device.is_whitelisted:
            return None
        
        # 检查是否在监控时段
        if not self.is_monitoring_active():
            return None
        
        # 计算实时速度
        upload_speed, download_speed = device.calculate_speed()
        
        # 检测上传阈值异常
        if upload_speed > self.upload_threshold > 0:
            reason = (f"上传速度超过阈值 - 当前: {upload_speed} 字节/秒, "
                     f"阈值: {self.upload_threshold} 字节/秒")
            event = self._create_anomaly_event(device, self.ANOMALY_UPLOAD_THRESHOLD, reason)
            event.upload_threshold = self.upload_threshold
            return event
        
        # 检测下载阈值异常
        if download_speed > self.download_threshold > 0:
            reason = (f"下载速度超过阈值 - 当前: {download_speed} 字节/秒, "
                     f"阈值: {self.download_threshold} 字节/秒")
            event = self._create_anomaly_event(device, self.ANOMALY_DOWNLOAD_THRESHOLD, reason)
            event.download_threshold = self.download_threshold
            return event
        
        # 检测已拦截设备是否仍在活动
        if device.is_blocked and device.is_online:
            reason = "已拦截设备仍在尝试网络活动"
            event = self._create_anomaly_event(device, self.ANOMALY_BLOCKED_DEVICE_ACTIVE, reason)
            return event
        
        # 清除连续异常状态（如果恢复正常）
        if device.consecutive_anomalies > 0:
            device.clear_anomaly_status()
        
        return None
    
    def _create_anomaly_event(self, device: DeviceInfo, anomaly_type: str, reason: str) -> AnomalyEvent:
        """
        创建异常事件
        
        Args:
            device: 设备信息
            anomaly_type: 异常类型
            reason: 异常原因
        
        Returns:
            AnomalyEvent 实例
        """
        with self._lock:
            event = AnomalyEvent(device, anomaly_type, reason)
            self._anomaly_events.append(event)
            self.total_anomalies += 1
            
            # 记录设备异常
            device.record_anomaly(reason)
            
            # 持久化到数据库
            try:
                device_id = self.storage.get_or_create_device(device.ip_address, device.mac_address)
                self.storage.save_anomaly_event(
                    device_id=device_id,
                    anomaly_type=anomaly_type,
                    reason=reason,
                    upload_speed=event.upload_speed,
                    download_speed=event.download_speed,
                    upload_threshold=event.upload_threshold,
                    download_threshold=event.download_threshold,
                    is_blocked=event.is_blocked
                )
            except Exception as e:
                print(f"[警告] 保存异常事件到数据库失败: {e}")
            
            return event
    
    def _trigger_alert(self, event: AnomalyEvent):
        """
        触发异常提醒
        
        Args:
            event: 异常事件
        """
        # 调用所有注册的提醒回调
        for callback in self._alert_callbacks.values():
            try:
                callback(event)
            except Exception as e:
                print(f"异常提醒回调出错: {e}")
    
    def _block_device(self, device: DeviceInfo, event: AnomalyEvent):
        """
        拦截设备
        
        Args:
            device: 设备信息
            event: 异常事件
        """
        with self._lock:
            # 检查是否已被拦截
            if device.is_blocked:
                return
            
            # 更新设备管理器状态（这会自动执行网络拦截）
            if self.device_manager.block_device(device.ip_address):
                event.is_blocked = True
                self.total_blocks += 1
                
                # 记录到数据库
                try:
                    device_id = self.storage.get_or_create_device(device.ip_address, device.mac_address)
                    self.storage.block_device(device_id, f"自动拦截: 连续 {device.consecutive_anomalies} 次异常")
                except Exception as e:
                    print(f"[警告] 记录拦截到数据库失败: {e}")
                
                print(f"[拦截] 设备 {device.ip_address} ({device.mac_address}) 已被拦截")
                print(f"        原因: 连续 {device.consecutive_anomalies} 次异常")
                
                # 调用拦截回调
                for callback in self._block_callbacks.values():
                    try:
                        callback(device)
                    except Exception as e:
                        print(f"拦截回调出错: {e}")
    
    def check_all_devices(self) -> List[AnomalyEvent]:
        """
        检查所有设备
        
        Returns:
            检测到的异常事件列表
        """
        events = []
        devices = self.device_manager.get_online_devices()
        
        for device in devices:
            event = self.check_device(device)
            if event:
                events.append(event)
                self._trigger_alert(event)
                
                # 检查是否需要自动拦截
                if self.auto_block:
                    if device.consecutive_anomalies >= self.consecutive_anomalies:
                        self._block_device(device, event)
        
        # 更新设备状态
        self.device_manager.update_device_status()
        
        return events
    
    def get_recent_anomalies(self, count: int = 50) -> List[AnomalyEvent]:
        """
        获取最近的异常事件
        
        Args:
            count: 返回的事件数量
        
        Returns:
            异常事件列表
        """
        with self._lock:
            return list(self._anomaly_events)[-count:]
    
    def get_anomalies_by_device(self, ip_or_mac: str) -> List[AnomalyEvent]:
        """
        获取指定设备的异常事件
        
        Args:
            ip_or_mac: IP地址或MAC地址
        
        Returns:
            异常事件列表
        """
        with self._lock:
            return [e for e in self._anomaly_events 
                   if e.device_ip == ip_or_mac or e.device_mac == ip_or_mac.lower()]
    
    def set_thresholds(self, upload_threshold: int = None, download_threshold: int = None):
        """
        设置流量阈值
        
        Args:
            upload_threshold: 上传阈值（字节/秒），None 表示不修改
            download_threshold: 下载阈值（字节/秒），None 表示不修改
        """
        if upload_threshold is not None:
            self.upload_threshold = upload_threshold
            self.config.set("anomaly.upload_threshold", upload_threshold)
        
        if download_threshold is not None:
            self.download_threshold = download_threshold
            self.config.set("anomaly.download_threshold", download_threshold)
    
    def set_monitoring_schedule(self, start_time: str, end_time: str, days: List[int] = None):
        """
        设置监控时段
        
        Args:
            start_time: 开始时间，格式 "HH:MM:SS"
            end_time: 结束时间，格式 "HH:MM:SS"
            days: 监控的星期几列表 (0=周一, 6=周日)
        """
        from utils import parse_time
        
        # 验证时间格式
        if parse_time(start_time) is None or parse_time(end_time) is None:
            raise ValueError("无效的时间格式，请使用 HH:MM:SS 格式")
        
        self.start_time = start_time
        self.end_time = end_time
        
        if days is not None:
            self.valid_days = [d for d in days if 0 <= d <= 6]
        
        # 保存配置
        self.config.set("monitoring.schedule.start_time", start_time)
        self.config.set("monitoring.schedule.end_time", end_time)
        self.config.set("monitoring.schedule.days", self.valid_days)
    
    def enable_auto_block(self, enabled: bool):
        """
        启用/禁用自动拦截
        
        Args:
            enabled: 是否启用
        """
        self.auto_block = enabled
        self.config.set("anomaly.auto_block", enabled)
    
    def get_stats(self) -> Dict:
        """
        获取异常检测器统计信息
        
        Returns:
            统计信息字典
        """
        with self._lock:
            recent_count = min(10, len(self._anomaly_events))
            recent_events = list(self._anomaly_events)[-recent_count:] if recent_count > 0 else []
            
            return {
                "upload_threshold": self.upload_threshold,
                "download_threshold": self.download_threshold,
                "consecutive_anomalies_trigger": self.consecutive_anomalies,
                "auto_block_enabled": self.auto_block,
                "monitoring_enabled": self.monitoring_enabled,
                "monitoring_start_time": self.start_time,
                "monitoring_end_time": self.end_time,
                "monitoring_days": self.valid_days,
                "total_anomalies": self.total_anomalies,
                "total_blocks": self.total_blocks,
                "events_count": len(self._anomaly_events),
                "recent_events": [e.to_dict() for e in recent_events]
            }


_detector_instance = None


def get_anomaly_detector() -> AnomalyDetector:
    """
    获取全局异常检测器实例
    
    Returns:
        AnomalyDetector 实例
    """
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = AnomalyDetector()
    return _detector_instance
