#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 主程序入口
功能：整合所有模块，提供命令行界面
"""

import os
import sys
import signal
import threading
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any

# 导入各模块
from config import get_config
from utils import format_bytes, format_speed, get_network_interfaces
from traffic_capture import get_traffic_capture, PacketInfo
from device_manager import get_device_manager, DeviceInfo
from anomaly_detector import get_anomaly_detector, AnomalyEvent
from data_storage import get_data_storage
from report_generator import get_report_generator
from permissions import get_permission_manager, Permission, Role, UserInfo


class TrafficMonitorApp:
    """
    流量监控应用主类
    整合所有模块并提供用户交互
    """
    
    def __init__(self):
        self.config = get_config()
        self.traffic_capture = get_traffic_capture()
        self.device_manager = get_device_manager()
        self.anomaly_detector = get_anomaly_detector()
        self.storage = get_data_storage()
        self.report_gen = get_report_generator()
        self.permission_manager = get_permission_manager()
        
        # 运行状态
        self.is_running = False
        self._monitor_thread: Optional[threading.Thread] = None
        self._stop_event: threading.Event = threading.Event()
        
        # 当前用户会话
        self._current_token: Optional[str] = None
        
        # 统计保存间隔（秒）
        self._stats_save_interval = 30
        self._last_save_time = 0
        
        # 注册信号处理
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        """
        处理退出信号
        """
        print("\n\n收到退出信号，正在停止监控...")
        self.stop()
        sys.exit(0)
    
    def login(self, username: str, password: str) -> bool:
        """
        用户登录
        
        Args:
            username: 用户名
            password: 密码
        
        Returns:
            是否登录成功
        """
        token = self.permission_manager.login(username, password)
        if token:
            self._current_token = token
            user = self.permission_manager.get_user_by_token(token)
            print(f"登录成功！欢迎, {username} (角色: {user.role.value})")
            return True
        else:
            print("登录失败：用户名或密码错误")
            return False
    
    def logout(self):
        """
        用户登出
        """
        if self._current_token:
            self.permission_manager.logout(self._current_token)
            self._current_token = None
            print("已登出")
    
    def _check_permission(self, permission: Permission) -> bool:
        """
        检查当前用户是否有指定权限
        
        Args:
            permission: 权限
        
        Returns:
            是否有权限
        """
        if not self._current_token:
            # 未登录，仅允许查看权限
            return permission in [Permission.VIEW_DASHBOARD, Permission.VIEW_DEVICES]
        
        return self.permission_manager.check_permission(self._current_token, permission)
    
    def _on_packet(self, packet_info: PacketInfo):
        """
        数据包到达回调
        
        Args:
            packet_info: 数据包信息
        """
        # 更新设备管理器
        self.device_manager.process_packet(packet_info)
    
    def _on_anomaly(self, event: AnomalyEvent):
        """
        异常事件回调
        
        Args:
            event: 异常事件
        """
        print(f"\n[异常提醒] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  设备: {event.device_ip} ({event.device_mac})")
        print(f"  类型: {event.anomaly_type}")
        print(f"  原因: {event.reason}")
        print(f"  上传速度: {format_speed(event.upload_speed)}")
        print(f"  下载速度: {format_speed(event.download_speed)}")
    
    def _monitor_loop(self):
        """
        监控主循环
        """
        print("监控线程已启动")
        
        while not self._stop_event.is_set():
            try:
                # 检查异常
                events = self.anomaly_detector.check_all_devices()
                
                # 更新设备状态
                self.device_manager.update_device_status()
                
                # 定期保存统计数据
                now = time.time()
                if now - self._last_save_time >= self._stats_save_interval:
                    self._save_current_stats()
                    self._last_save_time = now
                
                # 清理过期数据
                self.storage.cleanup_old_data()
                
            except Exception as e:
                print(f"监控循环出错: {e}")
            
            # 休眠
            time.sleep(1)
        
        print("监控线程已停止")
    
    def _save_current_stats(self):
        """
        保存当前统计数据到数据库
        """
        devices = self.device_manager.get_all_devices()
        
        for device in devices:
            # 获取或创建设备ID
            device_id = self.storage.get_or_create_device(device.ip_address, device.mac_address)
            
            # 保存流量统计
            self.storage.save_traffic_stats(
                device_id=device_id,
                upload_bytes=device.total_upload_bytes,
                download_bytes=device.total_download_bytes,
                upload_speed=device.current_upload_speed,
                download_speed=device.current_download_speed,
                session_upload=device.session_upload_bytes,
                session_download=device.session_download_bytes
            )
    
    def start(self):
        """
        启动监控
        """
        if self.is_running:
            print("监控已经在运行中")
            return
        
        print("=" * 60)
        print("局域网设备流量监控与异常拦截工具")
        print("=" * 60)
        
        # 显示网络接口信息
        print("\n[网络信息]")
        stats = self.traffic_capture.get_stats()
        print(f"  接口: {stats['interface']}")
        print(f"  本地IP: {stats['local_ip']}")
        print(f"  子网: {stats['subnet']}")
        
        # 显示阈值配置
        print("\n[阈值配置]")
        anomaly_stats = self.anomaly_detector.get_stats()
        print(f"  上传阈值: {format_bytes(anomaly_stats['upload_threshold'])}/s")
        print(f"  下载阈值: {format_bytes(anomaly_stats['download_threshold'])}/s")
        print(f"  连续异常触发: {anomaly_stats['consecutive_anomalies_trigger']} 次")
        print(f"  自动拦截: {'已启用' if anomaly_stats['auto_block_enabled'] else '已禁用'}")
        
        # 显示监控时段
        print("\n[监控时段]")
        print(f"  启用: {'是' if anomaly_stats['monitoring_enabled'] else '否'}")
        print(f"  开始时间: {anomaly_stats['monitoring_start_time']}")
        print(f"  结束时间: {anomaly_stats['monitoring_end_time']}")
        
        # 注册回调
        self.traffic_capture.register_callback("device_manager", self._on_packet)
        self.anomaly_detector.register_alert_callback("console", self._on_anomaly)
        
        # 启动流量捕获
        print("\n[启动流量捕获]")
        self.traffic_capture.start()
        
        # 启动监控线程
        self.is_running = True
        self._stop_event.clear()
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()
        
        print("\n监控已启动！按 Ctrl+C 停止")
        print("=" * 60)
    
    def stop(self):
        """
        停止监控
        """
        if not self.is_running:
            return
        
        print("\n正在停止监控...")
        
        # 停止监控线程
        self._stop_event.set()
        if self._monitor_thread and self._monitor_thread.is_alive():
            self._monitor_thread.join(timeout=3)
        
        # 停止流量捕获
        self.traffic_capture.stop()
        
        # 保存最后一次统计
        self._save_current_stats()
        
        self.is_running = False
        print("监控已停止")
    
    def show_devices(self):
        """
        显示设备列表
        """
        if not self._check_permission(Permission.VIEW_DEVICES):
            print("权限不足：无法查看设备列表")
            return
        
        devices = self.device_manager.get_all_devices()
        
        if not devices:
            print("当前没有发现设备")
            return
        
        print("\n" + "=" * 100)
        print(f"{'IP地址':<18} {'MAC地址':<20} {'状态':<8} {'上传速度':<15} {'下载速度':<15} {'上传总量':<15} {'下载总量':<15}")
        print("-" * 100)
        
        for device in devices:
            status = []
            if device.is_blocked:
                status.append("已拦截")
            if device.is_whitelisted:
                status.append("白名单")
            if device.is_online:
                status.append("在线")
            else:
                status.append("离线")
            
            status_str = ",".join(status)
            
            print(f"{device.ip_address:<18} {device.mac_address:<20} {status_str:<8} "
                  f"{format_speed(device.current_upload_speed):<15} "
                  f"{format_speed(device.current_download_speed):<15} "
                  f"{format_bytes(device.total_upload_bytes):<15} "
                  f"{format_bytes(device.total_download_bytes):<15}")
        
        print("=" * 100)
        print(f"共 {len(devices)} 个设备，在线 {sum(1 for d in devices if d.is_online)} 个")
    
    def show_stats(self):
        """
        显示统计信息
        """
        if not self._check_permission(Permission.VIEW_DASHBOARD):
            print("权限不足：无法查看统计信息")
            return
        
        print("\n" + "=" * 60)
        print("系统统计信息")
        print("=" * 60)
        
        # 流量捕获统计
        capture_stats = self.traffic_capture.get_stats()
        print("\n[流量捕获]")
        print(f"  状态: {'运行中' if capture_stats['is_capturing'] else '已停止'}")
        print(f"  已捕获数据包: {capture_stats['packets_captured']}")
        print(f"  已捕获字节数: {format_bytes(capture_stats['bytes_captured'])}")
        if capture_stats['start_time']:
            print(f"  运行时长: {capture_stats['duration_seconds']:.1f} 秒")
        
        # 设备统计
        device_stats = self.device_manager.get_stats()
        print("\n[设备统计]")
        print(f"  总设备数: {device_stats['total_devices']}")
        print(f"  在线设备: {device_stats['online_devices']}")
        print(f"  已拦截设备: {device_stats['blocked_devices']}")
        print(f"  白名单设备: {device_stats['whitelisted_devices']}")
        print(f"  总上传流量: {format_bytes(device_stats['total_upload_bytes'])}")
        print(f"  总下载流量: {format_bytes(device_stats['total_download_bytes'])}")
        
        # 异常统计
        anomaly_stats = self.anomaly_detector.get_stats()
        print("\n[异常统计]")
        print(f"  总异常次数: {anomaly_stats['total_anomalies']}")
        print(f"  总拦截次数: {anomaly_stats['total_blocks']}")
        print(f"  最近事件数: {anomaly_stats['events_count']}")
        
        # 数据库统计
        storage_stats = self.storage.get_stats()
        print("\n[数据库统计]")
        print(f"  数据库路径: {storage_stats['db_path']}")
        print(f"  数据库大小: {format_bytes(storage_stats['db_size_bytes'])}")
        print(f"  设备记录数: {storage_stats['total_devices']}")
        print(f"  流量记录数: {storage_stats['traffic_records']}")
        print(f"  异常记录数: {storage_stats['anomaly_events']}")
        print(f"  活跃拦截数: {storage_stats['active_blocks']}")
        
        print("=" * 60)
    
    def show_anomalies(self):
        """
        显示异常事件
        """
        if not self._check_permission(Permission.VIEW_ANOMALIES):
            print("权限不足：无法查看异常事件")
            return
        
        events = self.anomaly_detector.get_recent_anomalies(50)
        
        if not events:
            print("当前没有异常事件")
            return
        
        print("\n" + "=" * 100)
        print(f"{'时间':<20} {'设备IP':<18} {'异常类型':<25} {'上传速度':<12} {'下载速度':<12} {'状态':<10}")
        print("-" * 100)
        
        for event in events[-20:]:  # 显示最近20条
            status = "已拦截" if event.is_blocked else "提醒"
            print(f"{event.timestamp.strftime('%H:%M:%S'):<20} "
                  f"{event.device_ip:<18} "
                  f"{event.anomaly_type:<25} "
                  f"{format_speed(event.upload_speed):<12} "
                  f"{format_speed(event.download_speed):<12} "
                  f"{status:<10}")
        
        print("=" * 100)
        print(f"共 {len(events)} 条异常事件记录")
    
    def block_device(self, ip_or_mac: str):
        """
        拦截设备
        
        Args:
            ip_or_mac: IP地址或MAC地址
        """
        if not self._check_permission(Permission.BLOCK_DEVICES):
            print("权限不足：无法拦截设备")
            return
        
        if self.device_manager.block_device(ip_or_mac):
            # 记录到数据库
            device_id = self.storage.get_device_id(ip_or_mac)
            if device_id:
                self.storage.block_device(device_id, "手动拦截")
            
            print(f"设备 {ip_or_mac} 已被拦截")
        else:
            print(f"未找到设备: {ip_or_mac}")
    
    def unblock_device(self, ip_or_mac: str):
        """
        取消拦截设备
        
        Args:
            ip_or_mac: IP地址或MAC地址
        """
        if not self._check_permission(Permission.UNBLOCK_DEVICES):
            print("权限不足：无法取消拦截设备")
            return
        
        if self.device_manager.unblock_device(ip_or_mac):
            # 记录到数据库
            device_id = self.storage.get_device_id(ip_or_mac)
            if device_id:
                self.storage.unblock_device(device_id)
            
            print(f"设备 {ip_or_mac} 已取消拦截")
        else:
            print(f"未找到设备: {ip_or_mac}")
    
    def whitelist_device(self, ip_or_mac: str):
        """
        添加设备到白名单
        
        Args:
            ip_or_mac: IP地址或MAC地址
        """
        if not self._check_permission(Permission.WHITELIST_DEVICES):
            print("权限不足：无法管理白名单")
            return
        
        if self.device_manager.whitelist_device(ip_or_mac):
            print(f"设备 {ip_or_mac} 已加入白名单")
        else:
            print(f"未找到设备: {ip_or_mac}")
    
    def set_thresholds(self, upload_mb: float = None, download_mb: float = None):
        """
        设置流量阈值
        
        Args:
            upload_mb: 上传阈值(MB/s)
            download_mb: 下载阈值(MB/s)
        """
        if not self._check_permission(Permission.MANAGE_THRESHOLDS):
            print("权限不足：无法修改阈值")
            return
        
        upload_bytes = None
        download_bytes = None
        
        if upload_mb is not None:
            upload_bytes = int(upload_mb * 1024 * 1024)
            print(f"上传阈值设置为: {upload_mb} MB/s ({upload_bytes} 字节/s)")
        
        if download_mb is not None:
            download_bytes = int(download_mb * 1024 * 1024)
            print(f"下载阈值设置为: {download_mb} MB/s ({download_bytes} 字节/s)")
        
        self.anomaly_detector.set_thresholds(upload_bytes, download_bytes)
    
    def set_monitoring_schedule(self, start_time: str, end_time: str):
        """
        设置监控时段
        
        Args:
            start_time: 开始时间
            end_time: 结束时间
        """
        if not self._check_permission(Permission.MANAGE_SCHEDULE):
            print("权限不足：无法修改监控时段")
            return
        
        try:
            self.anomaly_detector.set_monitoring_schedule(start_time, end_time)
            print(f"监控时段设置为: {start_time} - {end_time}")
        except ValueError as e:
            print(f"设置失败: {e}")
    
    def generate_report(self, hours: int = 24, formats: List[str] = None):
        """
        生成报表
        
        Args:
            hours: 统计小时数
            formats: 导出格式列表
        """
        if not self._check_permission(Permission.VIEW_REPORTS):
            print("权限不足：无法生成报表")
            return
        
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=hours)
        
        if formats is None:
            formats = ['csv', 'json']
        
        print(f"\n生成报表 (最近 {hours} 小时)...")
        print(f"时间范围: {start_time.strftime('%Y-%m-%d %H:%M:%S')} - {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        
        generated = self.report_gen.generate_full_report(
            start_time=start_time,
            end_time=end_time,
            formats=formats
        )
        
        return generated
    
    def export_data(self, data_type: str, output_path: str):
        """
        导出数据
        
        Args:
            data_type: 数据类型 (traffic, anomaly, devices, logs)
            output_path: 输出路径
        """
        if not self._check_permission(Permission.EXPORT_DATA):
            print("权限不足：无法导出数据")
            return
        
        table_map = {
            'traffic': 'traffic_stats',
            'anomaly': 'anomaly_events',
            'devices': 'devices',
            'logs': 'system_logs'
        }
        
        table = table_map.get(data_type)
        if not table:
            print(f"无效的数据类型: {data_type}")
            print(f"可用类型: {', '.join(table_map.keys())}")
            return
        
        if self.storage.export_to_csv(table, output_path):
            print(f"数据已导出到: {output_path}")
        else:
            print("导出失败")
    
    def show_help(self):
        """
        显示帮助信息
        """
        print("\n" + "=" * 60)
        print("命令帮助")
        print("=" * 60)
        print("\n[监控控制]")
        print("  start          - 启动监控")
        print("  stop           - 停止监控")
        print("  status         - 显示当前状态")
        
        print("\n[查看命令]")
        print("  devices        - 显示设备列表")
        print("  stats          - 显示统计信息")
        print("  anomalies      - 显示异常事件")
        print("  interfaces     - 显示网络接口列表")
        
        print("\n[设备管理]")
        print("  block <IP/MAC>      - 拦截设备")
        print("  unblock <IP/MAC>    - 取消拦截设备")
        print("  whitelist <IP/MAC>  - 添加到白名单")
        
        print("\n[配置命令]")
        print("  threshold <upload> <download>  - 设置阈值(MB/s)")
        print("  schedule <start> <end>         - 设置监控时段")
        print("  autoblock <on/off>             - 启用/禁用自动拦截")
        
        print("\n[报表命令]")
        print("  report [hours] [formats]  - 生成报表")
        print("  export <type> <path>      - 导出数据")
        
        print("\n[用户命令]")
        print("  login <user> <pass>  - 用户登录")
        print("  logout               - 用户登出")
        print("  changepass <old> <new>  - 修改密码")
        
        print("\n[其他命令]")
        print("  help           - 显示帮助")
        print("  clear          - 清屏")
        print("  quit / exit    - 退出程序")
        print("=" * 60)


def interactive_mode():
    """
    交互模式
    """
    app = TrafficMonitorApp()
    
    print("\n" + "=" * 60)
    print("局域网设备流量监控与异常拦截工具")
    print("版本: 1.0.0")
    print("=" * 60)
    
    # 显示默认登录信息
    print("\n默认账户:")
    print("  管理员: admin / admin123")
    print("  操作员: operator / operator123")
    print("  查看者: viewer / viewer123")
    print("\n提示: 首次登录后请修改密码！")
    
    print("\n输入 'help' 查看命令列表，'quit' 退出程序")
    print("-" * 60)
    
    while True:
        try:
            # 获取用户输入
            if app._current_token:
                user = app.permission_manager.get_user_by_token(app._current_token)
                prompt = f"\n[{user.role.value}]> " if user else "\n> "
            else:
                prompt = "\n[访客]> "
            
            line = input(prompt).strip()
            if not line:
                continue
            
            parts = line.split()
            cmd = parts[0].lower()
            args = parts[1:]
            
            # 处理命令
            if cmd in ['quit', 'exit', 'q']:
                if app.is_running:
                    app.stop()
                print("再见！")
                break
            
            elif cmd == 'help':
                app.show_help()
            
            elif cmd == 'clear':
                os.system('cls' if os.name == 'nt' else 'clear')
            
            elif cmd == 'start':
                app.start()
            
            elif cmd == 'stop':
                app.stop()
            
            elif cmd == 'status':
                app.show_stats()
            
            elif cmd == 'devices':
                app.show_devices()
            
            elif cmd == 'stats':
                app.show_stats()
            
            elif cmd == 'anomalies':
                app.show_anomalies()
            
            elif cmd == 'interfaces':
                ifaces = get_network_interfaces()
                print("\n网络接口列表:")
                for i, iface in enumerate(ifaces):
                    print(f"  [{i}] {iface['name']}")
                    print(f"      IP: {iface['ip_address']}")
                    print(f"      MAC: {iface['mac_address']}")
                    print(f"      状态: {'运行中' if iface['is_up'] else '已停止'}")
            
            elif cmd == 'block' and len(args) >= 1:
                app.block_device(args[0])
            
            elif cmd == 'unblock' and len(args) >= 1:
                app.unblock_device(args[0])
            
            elif cmd == 'whitelist' and len(args) >= 1:
                app.whitelist_device(args[0])
            
            elif cmd == 'threshold' and len(args) >= 2:
                try:
                    upload = float(args[0])
                    download = float(args[1])
                    app.set_thresholds(upload, download)
                except ValueError:
                    print("无效的数值，使用示例: threshold 10 50")
            
            elif cmd == 'schedule' and len(args) >= 2:
                app.set_monitoring_schedule(args[0], args[1])
            
            elif cmd == 'autoblock' and len(args) >= 1:
                if not app._check_permission(Permission.MANAGE_ANOMALIES):
                    print("权限不足")
                    continue
                enabled = args[0].lower() in ['on', 'true', '1', 'yes']
                app.anomaly_detector.enable_auto_block(enabled)
                print(f"自动拦截: {'已启用' if enabled else '已禁用'}")
            
            elif cmd == 'report':
                hours = 24
                formats = ['csv', 'json']
                
                if len(args) >= 1:
                    try:
                        hours = int(args[0])
                    except ValueError:
                        pass
                
                if len(args) >= 2:
                    formats = args[1].split(',')
                
                app.generate_report(hours, formats)
            
            elif cmd == 'export' and len(args) >= 2:
                app.export_data(args[0], args[1])
            
            elif cmd == 'login' and len(args) >= 2:
                app.login(args[0], args[1])
            
            elif cmd == 'logout':
                app.logout()
            
            elif cmd == 'changepass' and len(args) >= 2:
                if not app._current_token:
                    print("请先登录")
                    continue
                user = app.permission_manager.get_user_by_token(app._current_token)
                if user and app.permission_manager.change_password(user.username, args[0], args[1]):
                    print("密码修改成功")
                else:
                    print("密码修改失败")
            
            else:
                print(f"未知命令: {cmd}")
                print("输入 'help' 查看命令列表")
                
        except KeyboardInterrupt:
            print("\n\n收到退出信号，正在关闭...")
            if app.is_running:
                app.stop()
            break
        except EOFError:
            print("\n退出中...")
            if app.is_running:
                app.stop()
            break
        except Exception as e:
            print(f"命令执行出错: {e}")


def main():
    """
    主函数
    """
    # 显示欢迎信息
    print("=" * 60)
    print("局域网设备流量监控与异常拦截工具")
    print("=" * 60)
    
    # 检查依赖
    try:
        from scapy.all import sniff
        print("[OK] scapy 已安装")
    except ImportError:
        print("[警告] scapy 未安装，流量捕获功能不可用")
        print("        请运行: pip install scapy")
    
    try:
        import pandas
        print("[OK] pandas 已安装")
    except ImportError:
        print("[警告] pandas 未安装，部分报表功能不可用")
    
    try:
        import matplotlib
        print("[OK] matplotlib 已安装")
    except ImportError:
        print("[警告] matplotlib 未安装，图表功能不可用")
    
    # 进入交互模式
    interactive_mode()


if __name__ == "__main__":
    main()
