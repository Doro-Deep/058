#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网设备流量监控与异常拦截工具 - 权限管理模块
功能：权限分级管理、用户角色管理、密码验证
"""

import os
import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set
from enum import Enum

from utils import Singleton
from config import get_config

try:
    import bcrypt
    HAS_BCRYPT = True
except ImportError:
    HAS_BCRYPT = False
    print("警告: bcrypt库未安装，密码安全性降低")


class Permission(Enum):
    """
    权限枚举
    """
    # 基础权限
    VIEW_DASHBOARD = "view_dashboard"
    VIEW_DEVICES = "view_devices"
    VIEW_TRAFFIC = "view_traffic"
    VIEW_REPORTS = "view_reports"
    
    # 管理权限
    MANAGE_DEVICES = "manage_devices"
    MANAGE_THRESHOLDS = "manage_thresholds"
    MANAGE_SCHEDULE = "manage_schedule"
    BLOCK_DEVICES = "block_devices"
    UNBLOCK_DEVICES = "unblock_devices"
    WHITELIST_DEVICES = "whitelist_devices"
    
    # 高级权限
    EXPORT_DATA = "export_data"
    VIEW_LOGS = "view_logs"
    MANAGE_USERS = "manage_users"
    SYSTEM_CONFIG = "system_config"
    VIEW_ANOMALIES = "view_anomalies"
    MANAGE_ANOMALIES = "manage_anomalies"


class Role(Enum):
    """
    用户角色枚举
    """
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"
    GUEST = "guest"


# 角色权限映射
ROLE_PERMISSIONS = {
    Role.ADMIN: {
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_DEVICES,
        Permission.VIEW_TRAFFIC,
        Permission.VIEW_REPORTS,
        Permission.MANAGE_DEVICES,
        Permission.MANAGE_THRESHOLDS,
        Permission.MANAGE_SCHEDULE,
        Permission.BLOCK_DEVICES,
        Permission.UNBLOCK_DEVICES,
        Permission.WHITELIST_DEVICES,
        Permission.EXPORT_DATA,
        Permission.VIEW_LOGS,
        Permission.MANAGE_USERS,
        Permission.SYSTEM_CONFIG,
        Permission.VIEW_ANOMALIES,
        Permission.MANAGE_ANOMALIES,
    },
    Role.OPERATOR: {
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_DEVICES,
        Permission.VIEW_TRAFFIC,
        Permission.VIEW_REPORTS,
        Permission.MANAGE_DEVICES,
        Permission.BLOCK_DEVICES,
        Permission.UNBLOCK_DEVICES,
        Permission.WHITELIST_DEVICES,
        Permission.VIEW_ANOMALIES,
        Permission.MANAGE_ANOMALIES,
        Permission.EXPORT_DATA,
    },
    Role.VIEWER: {
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_DEVICES,
        Permission.VIEW_TRAFFIC,
        Permission.VIEW_REPORTS,
        Permission.VIEW_ANOMALIES,
    },
    Role.GUEST: {
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_DEVICES,
    }
}


class UserInfo:
    """
    用户信息类
    """
    
    def __init__(self, username: str, role: Role, password_hash: str = None):
        self.username: str = username
        self.role: Role = role
        self.password_hash: str = password_hash or ""
        self.created_at: datetime = datetime.now()
        self.last_login: Optional[datetime] = None
        self.is_active: bool = True
        self.session_token: Optional[str] = None
        self.session_expiry: Optional[datetime] = None
    
    def has_permission(self, permission: Permission) -> bool:
        """
        检查用户是否有指定权限
        
        Args:
            permission: 权限
        
        Returns:
            是否有权限
        """
        if not self.is_active:
            return False
        
        perms = ROLE_PERMISSIONS.get(self.role, set())
        return permission in perms
    
    def to_dict(self) -> Dict:
        """
        转换为字典格式
        
        Returns:
            用户信息字典
        """
        return {
            "username": self.username,
            "role": self.role.value,
            "created_at": self.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            "last_login": self.last_login.strftime("%Y-%m-%d %H:%M:%S") if self.last_login else None,
            "is_active": self.is_active,
            "permissions": [p.value for p in ROLE_PERMISSIONS.get(self.role, [])]
        }


class PermissionManager(metaclass=Singleton):
    """
    权限管理器类（单例模式）
    负责用户管理、权限验证、会话管理
    """
    
    # 会话过期时间（小时）
    SESSION_EXPIRY_HOURS = 8
    
    def __init__(self):
        self.config = get_config()
        
        # 用户存储
        self._users: Dict[str, UserInfo] = {}
        
        # 会话存储
        self._sessions: Dict[str, UserInfo] = {}
        
        # 初始化默认用户
        self._init_default_users()
    
    def _init_default_users(self):
        """
        初始化默认用户
        """
        # 检查是否有配置中的管理员
        admin_username = self.config.get("permissions.admin_username", "admin")
        admin_password_hash = self.config.get("permissions.admin_password_hash")
        
        # 如果没有配置密码哈希，创建默认管理员
        if not admin_password_hash:
            default_password = "admin123"
            password_hash = self._hash_password(default_password)
            
            # 更新配置
            self.config.set("permissions.admin_password_hash", password_hash)
            
            # 创建默认管理员用户
            admin = UserInfo(admin_username, Role.ADMIN, password_hash)
            self._users[admin_username] = admin
            
            print(f"已创建默认管理员账户:")
            print(f"  用户名: {admin_username}")
            print(f"  密码: {default_password}")
            print(f"  建议首次登录后请修改密码！")
        else:
            # 从配置加载管理员
            admin = UserInfo(admin_username, Role.ADMIN, admin_password_hash)
            self._users[admin_username] = admin
        
        # 创建其他默认用户
        if "operator" not in self._users:
            operator = UserInfo("operator", Role.OPERATOR, self._hash_password("operator123"))
            self._users["operator"] = operator
        
        if "viewer" not in self._users:
            viewer = UserInfo("viewer", Role.VIEWER, self._hash_password("viewer123"))
            self._users["viewer"] = viewer
    
    def _hash_password(self, password: str) -> str:
        """
        哈希密码
        
        Args:
            password: 原始密码
        
        Returns:
            哈希后的密码
        """
        if HAS_BCRYPT:
            # 使用 bcrypt
            password_bytes = password.encode('utf-8')
            salt = bcrypt.gensalt()
            hashed = bcrypt.hashpw(password_bytes, salt)
            return hashed.decode('utf-8')
        else:
            # 回退到 SHA256（安全性较低）
            salt = secrets.token_hex(16)
            password_hash = hashlib.sha256((salt + password).encode('utf-8')).hexdigest()
            return f"sha256:{salt}:{password_hash}"
    
    def _verify_password(self, password: str, password_hash: str) -> bool:
        """
        验证密码
        
        Args:
            password: 原始密码
            password_hash: 哈希密码
        
        Returns:
            是否匹配
        """
        if not password_hash:
            return False
        
        if HAS_BCRYPT:
            try:
                # 检查是否是 bcrypt 格式
                if password_hash.startswith('$2b$') or password_hash.startswith('$2a$'):
                    return bcrypt.checkpw(
                        password.encode('utf-8'),
                        password_hash.encode('utf-8')
                    )
            except Exception:
                pass
        
        # 检查是否是 SHA256 格式
        if password_hash.startswith('sha256:'):
            parts = password_hash.split(':')
            if len(parts) == 3:
                salt = parts[1]
                stored_hash = parts[2]
                test_hash = hashlib.sha256((salt + password).encode('utf-8')).hexdigest()
                return test_hash == stored_hash
        
        return False
    
    def _generate_session_token(self) -> str:
        """
        生成会话令牌
        
        Returns:
            会话令牌
        """
        return secrets.token_hex(32)
    
    def _cleanup_expired_sessions(self):
        """
        清理过期会话
        """
        now = datetime.now()
        expired_tokens = [
            token for token, user in self._sessions.items()
            if user.session_expiry and user.session_expiry < now
        ]
        for token in expired_tokens:
            del self._sessions[token]
    
    def login(self, username: str, password: str) -> Optional[str]:
        """
        用户登录
        
        Args:
            username: 用户名
            password: 密码
        
        Returns:
            会话令牌或None（登录失败）
        """
        user = self._users.get(username)
        
        if not user or not user.is_active:
            return None
        
        if not self._verify_password(password, user.password_hash):
            return None
        
        # 生成会话令牌
        token = self._generate_session_token()
        
        # 设置会话信息
        user.last_login = datetime.now()
        user.session_token = token
        user.session_expiry = datetime.now() + timedelta(hours=self.SESSION_EXPIRY_HOURS)
        
        # 存储会话
        self._sessions[token] = user
        
        # 清理过期会话
        self._cleanup_expired_sessions()
        
        return token
    
    def logout(self, token: str) -> bool:
        """
        用户登出
        
        Args:
            token: 会话令牌
        
        Returns:
            是否成功
        """
        if token in self._sessions:
            user = self._sessions[token]
            user.session_token = None
            user.session_expiry = None
            del self._sessions[token]
            return True
        return False
    
    def validate_session(self, token: str) -> Optional[UserInfo]:
        """
        验证会话
        
        Args:
            token: 会话令牌
        
        Returns:
            用户信息或None（会话无效）
        """
        self._cleanup_expired_sessions()
        
        user = self._sessions.get(token)
        
        if not user:
            return None
        
        if user.session_expiry and user.session_expiry < datetime.now():
            del self._sessions[token]
            return None
        
        return user
    
    def get_user_by_token(self, token: str) -> Optional[UserInfo]:
        """
        通过会话令牌获取用户
        
        Args:
            token: 会话令牌
        
        Returns:
            用户信息或None
        """
        return self.validate_session(token)
    
    def check_permission(self, token: str, permission: Permission) -> bool:
        """
        检查会话用户是否有指定权限
        
        Args:
            token: 会话令牌
            permission: 权限
        
        Returns:
            是否有权限
        """
        user = self.validate_session(token)
        if not user:
            return False
        return user.has_permission(permission)
    
    def change_password(self, username: str, old_password: str, new_password: str) -> bool:
        """
        修改密码
        
        Args:
            username: 用户名
            old_password: 旧密码
            new_password: 新密码
        
        Returns:
            是否成功
        """
        user = self._users.get(username)
        
        if not user:
            return False
        
        if not self._verify_password(old_password, user.password_hash):
            return False
        
        # 更新密码
        user.password_hash = self._hash_password(new_password)
        
        # 如果是管理员，更新配置
        if user.role == Role.ADMIN:
            self.config.set("permissions.admin_password_hash", user.password_hash)
        
        return True
    
    def create_user(self, creator_token: str, username: str, password: str, role: Role) -> bool:
        """
        创建新用户（需要管理员权限）
        
        Args:
            creator_token: 创建者的会话令牌
            username: 新用户名
            password: 密码
            role: 角色
        
        Returns:
            是否成功
        """
        # 检查创建者权限
        creator = self.validate_session(creator_token)
        if not creator or creator.role != Role.ADMIN:
            return False
        
        # 检查用户名是否已存在
        if username in self._users:
            return False
        
        # 创建用户
        password_hash = self._hash_password(password)
        user = UserInfo(username, role, password_hash)
        self._users[username] = user
        
        return True
    
    def delete_user(self, token: str, username: str) -> bool:
        """
        删除用户（需要管理员权限）
        
        Args:
            token: 会话令牌
            username: 要删除的用户名
        
        Returns:
            是否成功
        """
        # 检查权限
        user = self.validate_session(token)
        if not user or user.role != Role.ADMIN:
            return False
        
        # 不能删除自己
        if username == user.username:
            return False
        
        # 删除用户
        if username in self._users:
            del self._users[username]
            return True
        
        return False
    
    def list_users(self, token: str) -> Optional[List[Dict]]:
        """
        列出所有用户（需要管理员权限）
        
        Args:
            token: 会话令牌
        
        Returns:
            用户列表或None（无权）
        """
        user = self.validate_session(token)
        if not user or user.role != Role.ADMIN:
            return None
        
        return [u.to_dict() for u in self._users.values()]
    
    def get_role_permissions(self, role: Role) -> Set[Permission]:
        """
        获取角色的权限列表
        
        Args:
            role: 角色
        
        Returns:
            权限集合
        """
        return ROLE_PERMISSIONS.get(role, set())
    
    def get_all_roles(self) -> List[Dict]:
        """
        获取所有角色及其权限
        
        Returns:
            角色列表
        """
        return [
            {
                "role": role.value,
                "permissions": [p.value for p in perms]
            }
            for role, perms in ROLE_PERMISSIONS.items()
        ]
    
    def get_current_user(self, token: str) -> Optional[UserInfo]:
        """
        获取当前登录用户
        
        Args:
            token: 会话令牌
        
        Returns:
            用户信息或None
        """
        return self.validate_session(token)


_permission_manager_instance = None


def get_permission_manager() -> PermissionManager:
    """
    获取全局权限管理器实例
    
    Returns:
        PermissionManager 实例
    """
    global _permission_manager_instance
    if _permission_manager_instance is None:
        _permission_manager_instance = PermissionManager()
    return _permission_manager_instance
