#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 报表生成模块
功能：流量统计报表生成、数据可视化、历史数据导出
"""

import os
import csv
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from collections import defaultdict

from utils import Singleton, format_bytes, format_speed, ensure_directory
from config import get_config
from data_storage import get_data_storage

try:
    import pandas as pd
    import numpy as np
    PANDAS_AVAILABLE = True
except ImportError:
    PANDAS_AVAILABLE = False
    print("警告: pandas库未安装，部分报表功能不可用")

try:
    import matplotlib.pyplot as plt
    import matplotlib
    matplotlib.use('Agg')  # 非交互式后端
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False
    print("警告: matplotlib库未安装，图表功能不可用")


class ReportGenerator(metaclass=Singleton):
    """
    报表生成器类（单例模式）
    负责生成各种统计报表、图表和数据导出
    """
    
    def __init__(self):
        self.config = get_config()
        self.storage = get_data_storage()
        self.output_dir = self.config.get("report.output_dir", "reports")
        ensure_directory(self.output_dir)
    
    def generate_traffic_summary(self, 
                                 start_time: Optional[datetime] = None,
                                 end_time: Optional[datetime] = None,
                                 device_id: Optional[int] = None) -> Dict[str, Any]:
        """
        生成流量摘要统计
        
        Args:
            start_time: 开始时间
            end_time: 结束时间
            device_id: 设备ID（可选，None表示所有设备）
        
        Returns:
            流量摘要字典
        """
        # 设置默认时间范围（最近24小时）
        if end_time is None:
            end_time = datetime.now()
        if start_time is None:
            start_time = end_time - timedelta(hours=24)
        
        # 获取流量数据
        traffic_data = self.storage.get_traffic_history(
            device_id=device_id,
            start_time=start_time,
            end_time=end_time,
            limit=10000
        )
        
        if not traffic_data:
            return {
                "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
                "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_upload_bytes": 0,
                "total_download_bytes": 0,
                "avg_upload_speed": 0,
                "avg_download_speed": 0,
                "peak_upload_speed": 0,
                "peak_download_speed": 0,
                "device_count": 0,
                "record_count": 0,
                "top_devices": [],
                "traffic_by_hour": []
            }
        
        # 计算统计数据
        total_upload = sum(row['upload_bytes'] for row in traffic_data)
        total_download = sum(row['download_bytes'] for row in traffic_data)
        
        avg_upload_speed = sum(row['upload_speed'] for row in traffic_data) / len(traffic_data)
        avg_download_speed = sum(row['download_speed'] for row in traffic_data) / len(traffic_data)
        
        peak_upload_speed = max(row['upload_speed'] for row in traffic_data)
        peak_download_speed = max(row['download_speed'] for row in traffic_data)
        
        # 按设备统计
        device_stats = defaultdict(lambda: {'upload': 0, 'download': 0, 'name': ''})
        for row in traffic_data:
            ip = row.get('ip_address', 'Unknown')
            name = row.get('name', '') or ip
            device_stats[ip]['upload'] += row['upload_bytes']
            device_stats[ip]['download'] += row['download_bytes']
            device_stats[ip]['name'] = name
        
        # 排序获取TOP设备
        sorted_devices = sorted(
            device_stats.items(),
            key=lambda x: x[1]['upload'] + x[1]['download'],
            reverse=True
        )
        
        top_devices = [
            {
                "ip": ip,
                "name": stats['name'],
                "upload_bytes": stats['upload'],
                "download_bytes": stats['download'],
                "total_bytes": stats['upload'] + stats['download']
            }
            for ip, stats in sorted_devices[:10]
        ]
        
        # 按小时统计
        hourly_stats = defaultdict(lambda: {'upload': 0, 'download': 0, 'count': 0})
        for row in traffic_data:
            try:
                ts = row['timestamp']
                if isinstance(ts, str):
                    ts = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
                hour_key = ts.strftime("%Y-%m-%d %H:00")
                hourly_stats[hour_key]['upload'] += row['upload_bytes']
                hourly_stats[hour_key]['download'] += row['download_bytes']
                hourly_stats[hour_key]['count'] += 1
            except Exception:
                pass
        
        traffic_by_hour = [
            {
                "hour": hour,
                "upload_bytes": stats['upload'],
                "download_bytes": stats['download'],
                "record_count": stats['count']
            }
            for hour, stats in sorted(hourly_stats.items())
        ]
        
        return {
            "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_upload_bytes": total_upload,
            "total_download_bytes": total_download,
            "avg_upload_speed": int(avg_upload_speed),
            "avg_download_speed": int(avg_download_speed),
            "peak_upload_speed": peak_upload_speed,
            "peak_download_speed": peak_download_speed,
            "device_count": len(device_stats),
            "record_count": len(traffic_data),
            "top_devices": top_devices,
            "traffic_by_hour": traffic_by_hour
        }
    
    def generate_anomaly_report(self,
                                 start_time: Optional[datetime] = None,
                                 end_time: Optional[datetime] = None,
                                 include_resolved: bool = False) -> Dict[str, Any]:
        """
        生成异常事件报告
        
        Args:
            start_time: 开始时间
            end_time: 结束时间
            include_resolved: 是否包含已解决的事件
        
        Returns:
            异常报告字典
        """
        if end_time is None:
            end_time = datetime.now()
        if start_time is None:
            start_time = end_time - timedelta(days=7)
        
        anomaly_data = self.storage.get_anomaly_history(
            start_time=start_time,
            end_time=end_time,
            limit=1000
        )
        
        if not anomaly_data:
            return {
                "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
                "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_anomalies": 0,
                "active_blocks": 0,
                "anomaly_types": {},
                "top_offending_devices": [],
                "recent_anomalies": []
            }
        
        # 按类型统计
        type_stats = defaultdict(int)
        for row in anomaly_data:
            anomaly_type = row.get('anomaly_type', 'unknown')
            type_stats[anomaly_type] += 1
        
        # 按设备统计
        device_stats = defaultdict(int)
        device_names = {}
        for row in anomaly_data:
            ip = row.get('ip_address', 'Unknown')
            name = row.get('name', '') or ip
            device_stats[ip] += 1
            device_names[ip] = name
        
        sorted_devices = sorted(
            device_stats.items(),
            key=lambda x: x[1],
            reverse=True
        )
        
        top_devices = [
            {
                "ip": ip,
                "name": device_names[ip],
                "anomaly_count": count
            }
            for ip, count in sorted_devices[:10]
        ]
        
        # 获取活跃拦截
        blocked_devices = self.storage.get_blocked_devices(active_only=True)
        
        return {
            "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_anomalies": len(anomaly_data),
            "active_blocks": len(blocked_devices),
            "anomaly_types": dict(type_stats),
            "top_offending_devices": top_devices,
            "recent_anomalies": anomaly_data[:20]
        }
    
    def export_to_csv(self, 
                      data: List[Dict], 
                      filename: str,
                      output_dir: Optional[str] = None) -> str:
        """
        导出数据到CSV文件
        
        Args:
            data: 数据列表
            filename: 文件名
            output_dir: 输出目录（可选）
        
        Returns:
            完整文件路径
        """
        if output_dir is None:
            output_dir = self.output_dir
        
        ensure_directory(output_dir)
        filepath = os.path.join(output_dir, filename)
        
        if not data:
            with open(filepath, 'w', newline='', encoding='utf-8-sig') as f:
                f.write("")
            return filepath
        
        # 获取所有列名
        fieldnames = set()
        for row in data:
            fieldnames.update(row.keys())
        fieldnames = sorted(fieldnames)
        
        with open(filepath, 'w', newline='', encoding='utf-8-sig') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(data)
        
        return filepath
    
    def export_to_json(self,
                       data: Dict[str, Any],
                       filename: str,
                       output_dir: Optional[str] = None) -> str:
        """
        导出数据到JSON文件
        
        Args:
            data: 数据字典
            filename: 文件名
            output_dir: 输出目录（可选）
        
        Returns:
            完整文件路径
        """
        if output_dir is None:
            output_dir = self.output_dir
        
        ensure_directory(output_dir)
        filepath = os.path.join(output_dir, filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2, default=str)
        
        return filepath
    
    def export_to_excel(self,
                        data_dict: Dict[str, List[Dict]],
                        filename: str,
                        output_dir: Optional[str] = None) -> Optional[str]:
        """
        导出数据到Excel文件（需要pandas和openpyxl）
        
        Args:
            data_dict: 表名到数据列表的映射
            filename: 文件名
            output_dir: 输出目录（可选）
        
        Returns:
            完整文件路径或None（失败时）
        """
        if not PANDAS_AVAILABLE:
            print("错误: pandas库未安装，无法导出Excel")
            return None
        
        if output_dir is None:
            output_dir = self.output_dir
        
        ensure_directory(output_dir)
        filepath = os.path.join(output_dir, filename)
        
        try:
            with pd.ExcelWriter(filepath, engine='openpyxl') as writer:
                for sheet_name, data in data_dict.items():
                    if data:
                        df = pd.DataFrame(data)
                        # 限制工作表名称长度（Excel限制31字符）
                        sheet_name = sheet_name[:31]
                        df.to_excel(writer, sheet_name=sheet_name, index=False)
            
            return filepath
        except Exception as e:
            print(f"导出Excel失败: {e}")
            return None
    
    def generate_traffic_chart(self,
                                summary: Dict[str, Any],
                                filename: str,
                                output_dir: Optional[str] = None) -> Optional[str]:
        """
        生成流量趋势图表（需要matplotlib）
        
        Args:
            summary: 流量摘要（来自generate_traffic_summary）
            filename: 文件名
            output_dir: 输出目录（可选）
        
        Returns:
            图表文件路径或None（失败时）
        """
        if not MATPLOTLIB_AVAILABLE:
            print("警告: matplotlib库未安装，无法生成图表")
            return None
        
        if output_dir is None:
            output_dir = self.output_dir
        
        ensure_directory(output_dir)
        filepath = os.path.join(output_dir, filename)
        
        try:
            traffic_by_hour = summary.get('traffic_by_hour', [])
            if not traffic_by_hour:
                return None
            
            # 准备数据
            hours = [h['hour'].split()[-1] for h in traffic_by_hour]  # 只取时间部分
            uploads = [h['upload_bytes'] for h in traffic_by_hour]
            downloads = [h['download_bytes'] for h in traffic_by_hour]
            
            # 创建图表
            fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 10))
            
            # 图1：上传下载流量
            x = range(len(hours))
            width = 0.35
            
            ax1.bar([i - width/2 for i in x], uploads, width, label='上传', color='skyblue')
            ax1.bar([i + width/2 for i in x], downloads, width, label='下载', color='lightcoral')
            
            ax1.set_xlabel('时间（小时）')
            ax1.set_ylabel('流量（字节）')
            ax1.set_title('流量趋势图')
            ax1.set_xticks(x)
            ax1.set_xticklabels(hours, rotation=45, ha='right')
            ax1.legend()
            ax1.grid(True, alpha=0.3)
            
            # 图2：TOP设备饼图
            top_devices = summary.get('top_devices', [])
            if top_devices:
                labels = [d['name'] for d in top_devices]
                sizes = [d['total_bytes'] for d in top_devices]
                
                # 确保有数据
                if sum(sizes) > 0:
                    ax2.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=90)
                    ax2.set_title('TOP设备流量分布')
                    ax2.axis('equal')  # 确保饼图是圆形
            
            plt.tight_layout()
            plt.savefig(filepath, dpi=150, bbox_inches='tight')
            plt.close(fig)
            
            return filepath
            
        except Exception as e:
            print(f"生成图表失败: {e}")
            return None
    
    def generate_full_report(self,
                             start_time: Optional[datetime] = None,
                             end_time: Optional[datetime] = None,
                             formats: Optional[List[str]] = None) -> Dict[str, str]:
        """
        生成完整报表
        
        Args:
            start_time: 开始时间
            end_time: 结束时间
            formats: 导出格式列表（'csv', 'json', 'excel', 'chart'）
        
        Returns:
            生成的文件路径字典
        """
        if formats is None:
            formats = self.config.get("report.format", ["csv", "json"])
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        generated_files = {}
        
        # 生成流量摘要
        print("生成流量摘要...")
        traffic_summary = self.generate_traffic_summary(start_time, end_time)
        
        # 生成异常报告
        print("生成异常报告...")
        anomaly_report = self.generate_anomaly_report(start_time, end_time)
        
        # 准备报告数据
        report_data = {
            "report_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "time_range": {
                "start": traffic_summary["start_time"],
                "end": traffic_summary["end_time"]
            },
            "traffic_summary": traffic_summary,
            "anomaly_report": anomaly_report
        }
        
        # 导出JSON
        if 'json' in formats:
            print("导出JSON...")
            json_file = self.export_to_json(report_data, f"traffic_report_{timestamp}.json")
            generated_files["json"] = json_file
        
        # 导出CSV
        if 'csv' in formats:
            print("导出CSV...")
            # 流量数据
            traffic_data = self.storage.get_traffic_history(
                start_time=start_time, end_time=end_time, limit=10000
            )
            if traffic_data:
                csv_traffic = self.export_to_csv(traffic_data, f"traffic_data_{timestamp}.csv")
                generated_files["csv_traffic"] = csv_traffic
            
            # 异常数据
            anomaly_data = self.storage.get_anomaly_history(
                start_time=start_time, end_time=end_time, limit=1000
            )
            if anomaly_data:
                csv_anomaly = self.export_to_csv(anomaly_data, f"anomaly_data_{timestamp}.csv")
                generated_files["csv_anomaly"] = csv_anomaly
        
        # 导出Excel
        if 'excel' in formats and PANDAS_AVAILABLE:
            print("导出Excel...")
            excel_data = {}
            
            traffic_data = self.storage.get_traffic_history(
                start_time=start_time, end_time=end_time, limit=10000
            )
            if traffic_data:
                excel_data["流量统计"] = traffic_data
            
            anomaly_data = self.storage.get_anomaly_history(
                start_time=start_time, end_time=end_time, limit=1000
            )
            if anomaly_data:
                excel_data["异常事件"] = anomaly_data
            
            devices = self.storage.get_all_devices()
            if devices:
                excel_data["设备列表"] = devices
            
            if excel_data:
                excel_file = self.export_to_excel(excel_data, f"traffic_report_{timestamp}.xlsx")
                if excel_file:
                    generated_files["excel"] = excel_file
        
        # 生成图表
        if 'chart' in formats and MATPLOTLIB_AVAILABLE:
            print("生成图表...")
            chart_file = self.generate_traffic_chart(traffic_summary, f"traffic_chart_{timestamp}.png")
            if chart_file:
                generated_files["chart"] = chart_file
        
        print(f"报表生成完成，共生成 {len(generated_files)} 个文件")
        for file_type, filepath in generated_files.items():
            print(f"  [{file_type}]: {filepath}")
        
        return generated_files
    
    def get_stats(self) -> Dict[str, Any]:
        """
        获取报表生成器统计
        
        Returns:
            统计信息字典
        """
        return {
            "output_directory": self.output_dir,
            "pandas_available": PANDAS_AVAILABLE,
            "matplotlib_available": MATPLOTLIB_AVAILABLE,
            "default_formats": self.config.get("report.format", ["csv", "json"])
        }


_report_generator_instance = None


def get_report_generator() -> ReportGenerator:
    """
    获取全局报表生成器实例
    
    Returns:
        ReportGenerator 实例
    """
    global _report_generator_instance
    if _report_generator_instance is None:
        _report_generator_instance = ReportGenerator()
    return _report_generator_instance
