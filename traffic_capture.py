#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 流量捕获模块
功能：使用scapy捕获网络数据包，提取源/目标IP，计算流量大小
"""

import threading
import time
from datetime import datetime
from typing import Dict, Optional, Callable
from collections import defaultdict

try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Ether, ARP
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False
    print("警告: scapy库未安装，流量捕获功能不可用")
    print("请运行: pip install scapy")

from utils import Singleton, get_default_interface, is_ip_in_subnet, get_subnet
from config import get_config


class PacketInfo:
    """
    数据包信息类
    封装捕获到的数据包的关键信息
    """
    
    def __init__(self):
        self.timestamp: datetime = datetime.now()
        self.packet_size: int = 0
        self.src_mac: str = ""
        self.dst_mac: str = ""
        self.src_ip: str = ""
        self.dst_ip: str = ""
        self.ip_version: int = 4
        self.protocol: str = "UNKNOWN"
        self.src_port: int = 0
        self.dst_port: int = 0
        self.is_upload: bool = False
        self.is_download: bool = False
        self.raw_packet = None


class TrafficCapture(metaclass=Singleton):
    """
    流量捕获类（单例模式）
    负责捕获网络数据包并分发到回调函数
    """
    
    def __init__(self):
        self.config = get_config()
        self.interface: Optional[str] = None
        self.local_ip: Optional[str] = None
        self.local_mac: Optional[str] = None
        self.subnet: Optional[str] = None
        self.is_capturing: bool = False
        self.capture_thread: Optional[threading.Thread] = None
        self._stop_event: threading.Event = threading.Event()
        self._packet_callbacks: Dict[str, Callable] = {}
        self.packets_captured: int = 0
        self.bytes_captured: int = 0
        self.start_time: Optional[datetime] = None
        self._init_network_info()
    
    def _init_network_info(self):
        default_iface = get_default_interface()
        if default_iface:
            self.interface = default_iface.get("name")
            self.local_ip = default_iface.get("ip_address")
            self.local_mac = default_iface.get("mac_address")
            if self.local_ip and default_iface.get("netmask"):
                self.subnet = get_subnet(self.local_ip, default_iface.get("netmask"))
            else:
                self.subnet = f"{self.local_ip}/24" if self.local_ip else "192.168.1.0/24"
        
        config_interface = self.config.get("network.interface")
        config_subnet = self.config.get("network.subnet")
        if config_interface:
            self.interface = config_interface
        if config_subnet:
            self.subnet = config_subnet
    
    def register_callback(self, name: str, callback: Callable):
        self._packet_callbacks[name] = callback
    
    def unregister_callback(self, name: str):
        if name in self._packet_callbacks:
            del self._packet_callbacks[name]
    
    def _process_packet(self, packet):
        if not HAS_SCAPY:
            return
        
        try:
            packet_info = PacketInfo()
            packet_info.raw_packet = packet
            packet_info.packet_size = len(packet)
            
            if Ether in packet:
                packet_info.src_mac = packet[Ether].src.lower()
                packet_info.dst_mac = packet[Ether].dst.lower()
            
            if IP in packet:
                packet_info.ip_version = 4
                packet_info.src_ip = packet[IP].src
                packet_info.dst_ip = packet[IP].dst
                
                if self.local_ip:
                    if packet_info.src_ip == self.local_ip:
                        packet_info.is_upload = True
                    elif packet_info.dst_ip == self.local_ip:
                        packet_info.is_download = True
                    elif self.subnet:
                        src_in_subnet = is_ip_in_subnet(packet_info.src_ip, self.subnet)
                        dst_in_subnet = is_ip_in_subnet(packet_info.dst_ip, self.subnet)
                        if src_in_subnet and dst_in_subnet:
                            if self.local_mac:
                                if packet_info.src_mac == self.local_mac:
                                    packet_info.is_upload = True
                                elif packet_info.dst_mac == self.local_mac:
                                    packet_info.is_download = True
                
                if TCP in packet:
                    packet_info.protocol = "TCP"
                    packet_info.src_port = packet[TCP].sport
                    packet_info.dst_port = packet[TCP].dport
                elif UDP in packet:
                    packet_info.protocol = "UDP"
                    packet_info.src_port = packet[UDP].sport
                    packet_info.dst_port = packet[UDP].dport
                elif ICMP in packet:
                    packet_info.protocol = "ICMP"
            
            elif IPv6 in packet:
                packet_info.ip_version = 6
                packet_info.src_ip = packet[IPv6].src
                packet_info.dst_ip = packet[IPv6].dst
                if TCP in packet:
                    packet_info.protocol = "TCP"
                    packet_info.src_port = packet[TCP].sport
                    packet_info.dst_port = packet[TCP].dport
                elif UDP in packet:
                    packet_info.protocol = "UDP"
                    packet_info.src_port = packet[UDP].sport
                    packet_info.dst_port = packet[UDP].dport
            
            elif ARP in packet:
                packet_info.protocol = "ARP"
                packet_info.src_ip = packet[ARP].psrc
                packet_info.dst_ip = packet[ARP].pdst
                packet_info.src_mac = packet[ARP].hwsrc.lower()
                packet_info.dst_mac = packet[ARP].hwdst.lower()
            
            self.packets_captured += 1
            self.bytes_captured += packet_info.packet_size
            
            for callback in self._packet_callbacks.values():
                try:
                    callback(packet_info)
                except Exception:
                    pass
                    
        except Exception:
            pass
    
    def _capture_loop(self):
        if not HAS_SCAPY:
            print("错误: scapy库未安装")
            return
        
        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=0,
                stop_filter=lambda x: self._stop_event.is_set()
            )
        except Exception as e:
            print(f"流量捕获出错: {e}")
        finally:
            self.is_capturing = False
    
    def start(self):
        if self.is_capturing:
            return
        self.is_capturing = True
        self._stop_event.clear()
        self.start_time = datetime.now()
        self.packets_captured = 0
        self.bytes_captured = 0
        self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.capture_thread.start()
        print(f"开始流量捕获，接口: {self.interface}")
        print(f"本地IP: {self.local_ip}")
        print(f"子网: {self.subnet}")
    
    def stop(self):
        self._stop_event.set()
        self.is_capturing = False
        if self.capture_thread and self.capture_thread.is_alive():
            try:
                self.capture_thread.join(timeout=2)
            except Exception:
                pass
        print(f"停止流量捕获")
        print(f"捕获统计: {self.packets_captured} 个数据包, {self.bytes_captured} 字节")
    
    def get_stats(self) -> Dict:
        duration = 0
        if self.start_time:
            duration = (datetime.now() - self.start_time).total_seconds()
        return {
            "interface": self.interface,
            "local_ip": self.local_ip,
            "subnet": self.subnet,
            "is_capturing": self.is_capturing,
            "packets_captured": self.packets_captured,
            "bytes_captured": self.bytes_captured,
            "start_time": self.start_time.strftime("%Y-%m-%d %H:%M:%S") if self.start_time else None,
            "duration_seconds": duration,
            "callbacks_count": len(self._packet_callbacks)
        }


_capture_instance = None


def get_traffic_capture() -> TrafficCapture:
    global _capture_instance
    if _capture_instance is None:
        _capture_instance = TrafficCapture()
    return _capture_instance
