#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 数据存储模块
功能：SQLite数据库存储历史数据、数据持久化、历史数据留存与导出
"""

import os
import sqlite3
import threading
import json
import csv
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from contextlib import contextmanager

from utils import Singleton, ensure_directory, get_timestamp
from config import get_config


class DataStorage(metaclass=Singleton):
    """
    数据存储类（单例模式）
    使用SQLite数据库持久化存储流量数据和异常事件
    """
    
    # 数据库表结构
    TABLE_DEVICES = """
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT NOT NULL,
        mac_address TEXT NOT NULL,
        name TEXT DEFAULT '',
        hostname TEXT DEFAULT '',
        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        is_whitelisted INTEGER DEFAULT 0,
        tags TEXT DEFAULT '[]',
        notes TEXT DEFAULT '',
        UNIQUE(mac_address)
    )
    """
    
    TABLE_TRAFFIC_STATS = """
    CREATE TABLE IF NOT EXISTS traffic_stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        upload_bytes INTEGER DEFAULT 0,
        download_bytes INTEGER DEFAULT 0,
        upload_speed INTEGER DEFAULT 0,
        download_speed INTEGER DEFAULT 0,
        session_upload INTEGER DEFAULT 0,
        session_download INTEGER DEFAULT 0,
        FOREIGN KEY (device_id) REFERENCES devices (id)
    )
    """
    
    TABLE_ANOMALY_EVENTS = """
    CREATE TABLE IF NOT EXISTS anomaly_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        anomaly_type TEXT NOT NULL,
        reason TEXT DEFAULT '',
        upload_speed INTEGER DEFAULT 0,
        download_speed INTEGER DEFAULT 0,
        upload_threshold INTEGER DEFAULT 0,
        download_threshold INTEGER DEFAULT 0,
        is_blocked INTEGER DEFAULT 0,
        is_resolved INTEGER DEFAULT 0,
        resolved_time TIMESTAMP NULL,
        FOREIGN KEY (device_id) REFERENCES devices (id)
    )
    """
    
    TABLE_BLOCKED_DEVICES = """
    CREATE TABLE IF NOT EXISTS blocked_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL,
        block_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        unblock_time TIMESTAMP NULL,
        block_reason TEXT DEFAULT '',
        is_active INTEGER DEFAULT 1,
        FOREIGN KEY (device_id) REFERENCES devices (id)
    )
    """
    
    TABLE_SYSTEM_LOGS = """
    CREATE TABLE IF NOT EXISTS system_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        level TEXT DEFAULT 'INFO',
        module TEXT DEFAULT '',
        message TEXT NOT NULL,
        details TEXT DEFAULT ''
    )
    """
    
    def __init__(self):
        self.config = get_config()
        self.db_path: str = self.config.get("storage.database", "data/traffic_monitor.db")
        self.retention_days: int = self.config.get("storage.retention_days", 30)
        
        # 数据库连接池（线程安全）
        self._local = threading.local()
        self._lock: threading.RLock = threading.RLock()
        
        # 确保数据目录存在
        ensure_directory(os.path.dirname(self.db_path))
        
        # 初始化数据库
        self._init_database()
    
    @contextmanager
    def _get_connection(self):
        """
        获取数据库连接（线程安全）
        
        Yields:
            sqlite3.Connection 连接对象
        """
        if not hasattr(self._local, 'connection'):
            self._local.connection = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                isolation_level=None
            )
            self._local.connection.row_factory = sqlite3.Row
        
        with self._lock:
            try:
                yield self._local.connection
            except Exception:
                self._local.connection.rollback()
                raise
            finally:
                pass
    
    def _init_database(self):
        """
        初始化数据库表结构
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 创建表
            cursor.execute(self.TABLE_DEVICES)
            cursor.execute(self.TABLE_TRAFFIC_STATS)
            cursor.execute(self.TABLE_ANOMALY_EVENTS)
            cursor.execute(self.TABLE_BLOCKED_DEVICES)
            cursor.execute(self.TABLE_SYSTEM_LOGS)
            
            # 创建索引以提高查询性能
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac_address)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip_address)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic_stats(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_traffic_device ON traffic_stats(device_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_anomaly_timestamp ON anomaly_events(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_anomaly_device ON anomaly_events(device_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON system_logs(timestamp)")
            
            conn.commit()
            
            self.log("INFO", "data_storage", "数据库初始化完成", f"数据库路径: {self.db_path}")
    
    def log(self, level: str, module: str, message: str, details: str = ""):
        """
        记录系统日志
        
        Args:
            level: 日志级别 (DEBUG, INFO, WARNING, ERROR)
            module: 模块名称
            message: 日志消息
            details: 详细信息
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO system_logs (level, module, message, details)
                VALUES (?, ?, ?, ?)
            """, (level, module, message, details))
            conn.commit()
    
    def get_or_create_device(self, ip_address: str, mac_address: str) -> int:
        """
        获取或创建设备记录
        
        Args:
            ip_address: IP地址
            mac_address: MAC地址
        
        Returns:
            设备ID
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 先尝试通过MAC地址查找
            cursor.execute("SELECT id FROM devices WHERE mac_address = ?", (mac_address.lower(),))
            row = cursor.fetchone()
            
            if row:
                device_id = row[0]
                # 更新IP地址和最后活跃时间
                cursor.execute("""
                    UPDATE devices 
                    SET ip_address = ?, last_seen = CURRENT_TIMESTAMP 
                    WHERE id = ?
                """, (ip_address, device_id))
                conn.commit()
                return device_id
            
            # 尝试通过IP查找
            cursor.execute("SELECT id FROM devices WHERE ip_address = ?", (ip_address,))
            row = cursor.fetchone()
            
            if row:
                device_id = row[0]
                # 更新MAC地址和最后活跃时间
                cursor.execute("""
                    UPDATE devices 
                    SET mac_address = ?, last_seen = CURRENT_TIMESTAMP 
                    WHERE id = ?
                """, (mac_address.lower(), device_id))
                conn.commit()
                return device_id
            
            # 创建新设备
            cursor.execute("""
                INSERT INTO devices (ip_address, mac_address, first_seen, last_seen)
                VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            """, (ip_address, mac_address.lower()))
            conn.commit()
            return cursor.lastrowid
    
    def update_device_info(self, device_id: int, **kwargs):
        """
        更新设备信息
        
        Args:
            device_id: 设备ID
            **kwargs: 要更新的字段
        """
        allowed_fields = ['name', 'hostname', 'is_whitelisted', 'tags', 'notes']
        updates = []
        values = []
        
        for key, value in kwargs.items():
            if key in allowed_fields:
                if key == 'tags' and isinstance(value, list):
                    value = json.dumps(value)
                updates.append(f"{key} = ?")
                values.append(value)
        
        if updates:
            values.append(device_id)
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(f"""
                    UPDATE devices SET {', '.join(updates)} WHERE id = ?
                """, values)
                conn.commit()
    
    def get_device_id(self, ip_or_mac: str) -> Optional[int]:
        """
        通过IP或MAC地址获取设备ID
        
        Args:
            ip_or_mac: IP地址或MAC地址
        
        Returns:
            设备ID或None
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 尝试MAC地址
            cursor.execute("SELECT id FROM devices WHERE mac_address = ?", (ip_or_mac.lower(),))
            row = cursor.fetchone()
            if row:
                return row[0]
            
            # 尝试IP地址
            cursor.execute("SELECT id FROM devices WHERE ip_address = ?", (ip_or_mac,))
            row = cursor.fetchone()
            if row:
                return row[0]
            
            return None
    
    def save_traffic_stats(self, device_id: int, upload_bytes: int, download_bytes: int,
                           upload_speed: int, download_speed: int,
                           session_upload: int = 0, session_download: int = 0):
        """
        保存流量统计数据
        
        Args:
            device_id: 设备ID
            upload_bytes: 总上传字节
            download_bytes: 总下载字节
            upload_speed: 上传速度
            download_speed: 下载速度
            session_upload: 会话上传字节
            session_download: 会话下载字节
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO traffic_stats 
                (device_id, upload_bytes, download_bytes, upload_speed, download_speed,
                 session_upload, session_download)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (device_id, upload_bytes, download_bytes, upload_speed, download_speed,
                  session_upload, session_download))
            conn.commit()
    
    def save_anomaly_event(self, device_id: int, anomaly_type: str, reason: str,
                           upload_speed: int = 0, download_speed: int = 0,
                           upload_threshold: int = 0, download_threshold: int = 0,
                           is_blocked: bool = False) -> int:
        """
        保存异常事件
        
        Args:
            device_id: 设备ID
            anomaly_type: 异常类型
            reason: 异常原因
            upload_speed: 上传速度
            download_speed: 下载速度
            upload_threshold: 上传阈值
            download_threshold: 下载阈值
            is_blocked: 是否已拦截
        
        Returns:
            事件ID
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO anomaly_events 
                (device_id, anomaly_type, reason, upload_speed, download_speed,
                 upload_threshold, download_threshold, is_blocked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (device_id, anomaly_type, reason, upload_speed, download_speed,
                  upload_threshold, download_threshold, int(is_blocked)))
            conn.commit()
            
            self.log("WARNING", "anomaly_detector", f"检测到异常: {anomaly_type}", 
                    f"设备ID: {device_id}, 原因: {reason}")
            
            return cursor.lastrowid
    
    def block_device(self, device_id: int, reason: str = "") -> bool:
        """
        记录设备拦截
        
        Args:
            device_id: 设备ID
            reason: 拦截原因
        
        Returns:
            是否成功
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 检查是否已有活跃的拦截记录
            cursor.execute("""
                SELECT id FROM blocked_devices 
                WHERE device_id = ? AND is_active = 1
            """, (device_id,))
            
            if cursor.fetchone():
                return True
            
            # 创建新的拦截记录
            cursor.execute("""
                INSERT INTO blocked_devices (device_id, block_reason, is_active)
                VALUES (?, ?, 1)
            """, (device_id, reason))
            conn.commit()
            
            self.log("WARNING", "device_manager", f"设备已被拦截", 
                    f"设备ID: {device_id}, 原因: {reason}")
            
            return True
    
    def unblock_device(self, device_id: int) -> bool:
        """
        记录设备取消拦截
        
        Args:
            device_id: 设备ID
        
        Returns:
            是否成功
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE blocked_devices 
                SET is_active = 0, unblock_time = CURRENT_TIMESTAMP
                WHERE device_id = ? AND is_active = 1
            """, (device_id,))
            conn.commit()
            
            self.log("INFO", "device_manager", f"设备已取消拦截", f"设备ID: {device_id}")
            
            return cursor.rowcount > 0
    
    def get_traffic_history(self, device_id: Optional[int] = None,
                           start_time: Optional[datetime] = None,
                           end_time: Optional[datetime] = None,
                           limit: int = 1000) -> List[Dict]:
        """
        获取流量历史数据
        
        Args:
            device_id: 设备ID（可选，None表示所有设备）
            start_time: 开始时间（可选）
            end_time: 结束时间（可选）
            limit: 返回记录数量限制
        
        Returns:
            流量记录列表
        """
        query = """
            SELECT ts.*, d.ip_address, d.mac_address, d.name
            FROM traffic_stats ts
            JOIN devices d ON ts.device_id = d.id
            WHERE 1=1
        """
        params = []
        
        if device_id is not None:
            query += " AND ts.device_id = ?"
            params.append(device_id)
        
        if start_time:
            query += " AND ts.timestamp >= ?"
            params.append(start_time.strftime("%Y-%m-%d %H:%M:%S"))
        
        if end_time:
            query += " AND ts.timestamp <= ?"
            params.append(end_time.strftime("%Y-%m-%d %H:%M:%S"))
        
        query += " ORDER BY ts.timestamp DESC LIMIT ?"
        params.append(limit)
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            return [dict(row) for row in rows]
    
    def get_anomaly_history(self, device_id: Optional[int] = None,
                            start_time: Optional[datetime] = None,
                            end_time: Optional[datetime] = None,
                            limit: int = 1000) -> List[Dict]:
        """
        获取异常事件历史
        
        Args:
            device_id: 设备ID（可选）
            start_time: 开始时间（可选）
            end_time: 结束时间（可选）
            limit: 返回记录数量限制
        
        Returns:
            异常事件列表
        """
        query = """
            SELECT ae.*, d.ip_address, d.mac_address, d.name
            FROM anomaly_events ae
            JOIN devices d ON ae.device_id = d.id
            WHERE 1=1
        """
        params = []
        
        if device_id is not None:
            query += " AND ae.device_id = ?"
            params.append(device_id)
        
        if start_time:
            query += " AND ae.timestamp >= ?"
            params.append(start_time.strftime("%Y-%m-%d %H:%M:%S"))
        
        if end_time:
            query += " AND ae.timestamp <= ?"
            params.append(end_time.strftime("%Y-%m-%d %H:%M:%S"))
        
        query += " ORDER BY ae.timestamp DESC LIMIT ?"
        params.append(limit)
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            return [dict(row) for row in rows]
    
    def get_all_devices(self) -> List[Dict]:
        """
        获取所有设备信息
        
        Returns:
            设备列表
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM devices ORDER BY last_seen DESC")
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
    
    def get_blocked_devices(self, active_only: bool = True) -> List[Dict]:
        """
        获取被拦截的设备
        
        Args:
            active_only: 是否只获取当前被拦截的
        
        Returns:
            拦截设备列表
        """
        query = """
            SELECT bd.*, d.ip_address, d.mac_address, d.name
            FROM blocked_devices bd
            JOIN devices d ON bd.device_id = d.id
        """
        params = []
        
        if active_only:
            query += " WHERE bd.is_active = 1"
        
        query += " ORDER BY bd.block_time DESC"
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
    
    def export_to_csv(self, table_name: str, output_path: str,
                       start_time: Optional[datetime] = None,
                       end_time: Optional[datetime] = None) -> bool:
        """
        导出数据到CSV文件
        
        Args:
            table_name: 表名 (traffic_stats, anomaly_events, devices, system_logs)
            output_path: 输出文件路径
            start_time: 开始时间（可选）
            end_time: 结束时间（可选）
        
        Returns:
            是否成功
        """
        valid_tables = ['traffic_stats', 'anomaly_events', 'devices', 'system_logs', 'blocked_devices']
        if table_name not in valid_tables:
            return False
        
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                
                query = f"SELECT * FROM {table_name} WHERE 1=1"
                params = []
                
                if start_time and table_name != 'devices':
                    query += " AND timestamp >= ?"
                    params.append(start_time.strftime("%Y-%m-%d %H:%M:%S"))
                
                if end_time and table_name != 'devices':
                    query += " AND timestamp <= ?"
                    params.append(end_time.strftime("%Y-%m-%d %H:%M:%S"))
                
                cursor.execute(query, params)
                rows = cursor.fetchall()
                
                if not rows:
                    return True
                
                # 获取列名
                columns = [desc[0] for desc in cursor.description]
                
                # 写入CSV
                ensure_directory(os.path.dirname(output_path))
                with open(output_path, 'w', newline='', encoding='utf-8-sig') as f:
                    writer = csv.writer(f)
                    writer.writerow(columns)
                    for row in rows:
                        writer.writerow(list(row))
                
                self.log("INFO", "data_storage", f"数据导出成功", 
                        f"表: {table_name}, 输出: {output_path}")
                
                return True
                
        except Exception as e:
            self.log("ERROR", "data_storage", f"数据导出失败", str(e))
            return False
    
    def cleanup_old_data(self):
        """
        清理过期数据
        """
        if self.retention_days <= 0:
            return
        
        cutoff_date = datetime.now() - timedelta(days=self.retention_days)
        cutoff_str = cutoff_date.strftime("%Y-%m-%d %H:%M:%S")
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 删除过期的流量统计
            cursor.execute("DELETE FROM traffic_stats WHERE timestamp < ?", (cutoff_str,))
            traffic_deleted = cursor.rowcount
            
            # 删除过期的异常事件
            cursor.execute("DELETE FROM anomaly_events WHERE timestamp < ?", (cutoff_str,))
            anomaly_deleted = cursor.rowcount
            
            # 删除过期的系统日志
            cursor.execute("DELETE FROM system_logs WHERE timestamp < ?", (cutoff_str,))
            logs_deleted = cursor.rowcount
            
            # 清理已解除拦截的记录（保留30天）
            unblock_cutoff = datetime.now() - timedelta(days=30)
            cursor.execute("""
                DELETE FROM blocked_devices 
                WHERE is_active = 0 AND unblock_time < ?
            """, (unblock_cutoff.strftime("%Y-%m-%d %H:%M:%S"),))
            
            conn.commit()
            
            self.log("INFO", "data_storage", "数据清理完成", 
                    f"删除流量记录: {traffic_deleted}, 异常事件: {anomaly_deleted}, 日志: {logs_deleted}")
    
    def get_stats(self) -> Dict:
        """
        获取存储统计信息
        
        Returns:
            统计信息字典
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            stats = {
                "db_path": self.db_path,
                "retention_days": self.retention_days,
            }
            
            # 设备数量
            cursor.execute("SELECT COUNT(*) FROM devices")
            stats["total_devices"] = cursor.fetchone()[0]
            
            # 流量记录数量
            cursor.execute("SELECT COUNT(*) FROM traffic_stats")
            stats["traffic_records"] = cursor.fetchone()[0]
            
            # 异常事件数量
            cursor.execute("SELECT COUNT(*) FROM anomaly_events")
            stats["anomaly_events"] = cursor.fetchone()[0]
            
            # 被拦截设备数量
            cursor.execute("SELECT COUNT(*) FROM blocked_devices WHERE is_active = 1")
            stats["active_blocks"] = cursor.fetchone()[0]
            
            # 数据库大小
            if os.path.exists(self.db_path):
                stats["db_size_bytes"] = os.path.getsize(self.db_path)
            else:
                stats["db_size_bytes"] = 0
            
            return stats


_storage_instance = None


def get_data_storage() -> DataStorage:
    """
    获取全局数据存储实例
    
    Returns:
        DataStorage 实例
    """
    global _storage_instance
    if _storage_instance is None:
        _storage_instance = DataStorage()
    return _storage_instance
