# -*- coding: utf-8 -*-
"""凌动文件夹守护神 - 配置管理。

负责默认配置生成、读写、校验、定时保护项与一键冻结项增删改，以及配置文件热重载。
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys
import uuid
from typing import Any, Dict, List, Optional

from security import UNFREEZE_MODE_TEXT, UNFREEZE_MODES, make_secret, verify_secret

APP_NAME = "凌动文件夹守护神"
APP_NAME_EN = "LingGuard"
APP_NAME_EN_FULL = "LingGuard Folder Sentinel"
APP_VERSION = "2027年新春版"
SUPPORT_PHONE = "18906920174"
OFFICIAL_SITE = "ai.excelyun.cn"
CUSTOMIZE_NOTE = "支持个性化定制 · 企业团体定制"

def _app_dir() -> str:
    """返回配置/状态/日志所在的持久目录。

    源码运行时为源码目录；PyInstaller 打包后优先使用 EXE 所在目录（便于直接
    编辑 config.json），若该目录不可写（如放在 Program Files）则退回 %APPDATA%。
    """
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        try:
            probe = os.path.join(exe_dir, ".write_probe")
            with open(probe, "w", encoding="ascii") as f:
                f.write("1")
            os.remove(probe)
            return exe_dir
        except OSError:
            folder = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), APP_NAME)
            os.makedirs(folder, exist_ok=True)
            return folder
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = _app_dir()
DEFAULT_CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
STATE_DIR = os.path.join(BASE_DIR, "state")

DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
DAY_CN = {"Mon": "一", "Tue": "二", "Wed": "三", "Thu": "四",
          "Fri": "五", "Sat": "六", "Sun": "日"}
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def default_config() -> Dict[str, Any]:
    """返回一份带示例规则的默认配置。"""
    return {
        "app": {
            "name": APP_NAME,
            "name_en": APP_NAME_EN_FULL,
            "version": APP_VERSION,
            "support_phone": SUPPORT_PHONE,
            "official_site": OFFICIAL_SITE,
        },
        "guard": {
            "check_interval_seconds": 20,       # 巡检周期（秒）
            "full_verify_interval_seconds": 180,  # 全量 ACL 校验周期（秒）
            "freeze_after_minutes": 10,          # 文件最后写入超过 N 分钟即固化
            "recursive": True,                   # 是否递归子文件夹
            "log_level": "INFO",
            "log_file": "logs/guard.log",
            "desktop_alert": True,               # 检测到篡改时弹窗告警
            "use_readonly_attr": False,          # 默认仅靠 ACL；设为 True 会阻止删除已固化文件
            "auto_repair_acl": True,             # 检测到 ACL 篡改自动修复
            "auto_quarantine_new_files": False,  # 窗口外出现新文件是否自动隔离
            "mirror_path": "",                   # 可选镜像目录，用于还原被加密/删除文件
        },
        # 解冻复核（企业定制版）：off=不校验；password=解冻需管理员口令；dual=管理员口令+复核人口令
        "unfreeze_policy": {
            "mode": "off",
            "admin_salt": "",
            "admin_hash": "",
            "reviewer_salt": "",
            "reviewer_hash": "",
        },
        "rules": [
            {
                "id": "rule_backup_demo",
                "name": "备份目录保护（示例）",
                "path": r"D:\Backup",
                "enabled": False,  # 示例规则默认不启用，避免误锁未指定目录
                "backup_account": "",  # 空=当前运行备份程序的账户；可填 EXCELYUN\seahart
                "windows": [
                    {"days": ["Mon", "Tue", "Wed", "Thu", "Fri"], "start": "02:00", "end": "03:30"},
                    {"days": ["Sat", "Sun"], "start": "12:00", "end": "13:00"},
                ],
                "freeze_after_minutes": 10,   # 留空则继承全局设置
                "recursive": True,            # 留空则继承全局设置
                "allow_delete_in_window": True,   # 窗口内允许删除子项（清理旧备份）
                "lock_outside_window": True,      # 窗口外全只读（禁止新建/删除/修改）
            }
        ],
        "frozen_folders": [
            {
                "id": "frozen_archive_demo",
                "name": "归档资料冻结（示例）",
                "path": r"D:\Archive",
                "recursive": True,
                "frozen": False,  # 示例条目默认未冻结，添加后点「冻结」即永久只读
                "frozen_at": "",
            }
        ],
    }


def validate_window(win: Dict[str, Any]) -> None:
    """校验单个时间段配置。"""
    if not isinstance(win, dict):
        raise ValueError("时间段必须是对象")
    for key in ("start", "end"):
        val = str(win.get(key, ""))
        if not TIME_RE.match(val):
            raise ValueError(f"时间段 {key} 格式错误，应为 HH:MM：{val}")
    days = win.get("days", ["ALL"])
    if isinstance(days, str):
        days = [days]
    if not isinstance(days, list) or not days:
        raise ValueError("days 必须是非空列表")
    for d in days:
        if d not in ("ALL", "WEEKDAYS", "WEEKENDS") and d not in DAY_NAMES:
            raise ValueError(f"未知星期标识：{d}")


def validate_rule(rule: Dict[str, Any]) -> None:
    """校验单个保护项配置。"""
    if not isinstance(rule, dict):
        raise ValueError("保护项必须是对象")
    path = str(rule.get("path", "")).strip()
    if not path:
        raise ValueError("保护路径不能为空")
    if not os.path.isabs(path):
        raise ValueError(f"保护路径必须是绝对路径：{path}")
    windows = rule.get("windows", [])
    if not isinstance(windows, list):
        raise ValueError("windows 必须是列表")
    for win in windows:
        validate_window(win)
    for key in ("freeze_after_minutes", "check_interval_seconds"):
        if key in rule and rule[key] is not None:
            try:
                if float(rule[key]) < 0:
                    raise ValueError()
            except (TypeError, ValueError):
                raise ValueError(f"{key} 必须是非负数字")


def validate_frozen(entry: Dict[str, Any]) -> None:
    """校验单个一键冻结项配置。"""
    if not isinstance(entry, dict):
        raise ValueError("冻结项必须是对象")
    path = str(entry.get("path", "")).strip()
    if not path:
        raise ValueError("冻结文件夹路径不能为空")
    if not os.path.isabs(path):
        raise ValueError(f"冻结文件夹路径必须是绝对路径：{path}")


def normalize_config(data: Dict[str, Any]) -> Dict[str, Any]:
    """补齐缺失字段并校验整个配置。"""
    base = default_config()
    if not isinstance(data, dict):
        raise ValueError("配置文件根节点必须是对象")
    merged = copy.deepcopy(base)
    for section in ("app", "guard", "unfreeze_policy"):
        if isinstance(data.get(section), dict):
            merged[section].update(data[section])
    pol = merged["unfreeze_policy"]
    pol["mode"] = str(pol.get("mode") or "off").strip().lower()
    if pol["mode"] not in UNFREEZE_MODES:
        raise ValueError(f"unfreeze_policy.mode 无效：{pol['mode']}（可选 off / password / dual）")
    for key in ("admin_salt", "admin_hash", "reviewer_salt", "reviewer_hash"):
        pol[key] = str(pol.get(key) or "")
    if pol["mode"] != "off" and not (pol["admin_salt"] and pol["admin_hash"]):
        raise ValueError("unfreeze_policy 已开启复核，但缺少管理员口令摘要，请重新设置解冻复核")
    if pol["mode"] == "dual" and not (pol["reviewer_salt"] and pol["reviewer_hash"]):
        raise ValueError("unfreeze_policy 为双人复核，但缺少复核人口令摘要，请重新设置解冻复核")
    rules = data.get("rules")
    if rules is not None:
        if not isinstance(rules, list):
            raise ValueError("rules 必须是列表")
        merged["rules"] = []
        for raw in rules:
            rule = copy.deepcopy(raw)
            rule.setdefault("id", uuid.uuid4().hex[:12])
            rule.setdefault("name", os.path.basename(str(rule.get("path", "未命名"))))
            rule.setdefault("enabled", True)
            rule.setdefault("backup_account", "")
            rule.setdefault("windows", [])
            rule.setdefault("freeze_after_minutes", None)
            rule.setdefault("recursive", None)
            rule.setdefault("allow_delete_in_window", True)
            rule.setdefault("lock_outside_window", True)
            validate_rule(rule)
            merged["rules"].append(rule)
    frozen = data.get("frozen_folders")
    if frozen is not None:
        if not isinstance(frozen, list):
            raise ValueError("frozen_folders 必须是列表")
        merged["frozen_folders"] = []
        for raw in frozen:
            entry = copy.deepcopy(raw)
            entry.setdefault("id", "fz_" + uuid.uuid4().hex[:10])
            entry.setdefault("name", os.path.basename(str(entry.get("path", "未命名"))))
            entry.setdefault("recursive", True)
            entry.setdefault("frozen", False)
            entry.setdefault("frozen_at", "")
            validate_frozen(entry)
            merged["frozen_folders"].append(entry)
    return merged


class ConfigManager:
    """配置文件管理器，支持外部修改后热重载。"""

    def __init__(self, path: str = DEFAULT_CONFIG_PATH):
        self.path = os.path.abspath(path)
        self._mtime: float = 0.0
        self.data: Dict[str, Any] = default_config()
        self.load()

    def load(self) -> Dict[str, Any]:
        if not os.path.exists(self.path):
            self.data = default_config()
            self.save()
            return self.data
        with open(self.path, "r", encoding="utf-8-sig") as f:
            raw = json.load(f)
        self.data = normalize_config(raw)
        self._mtime = os.path.getmtime(self.path)
        return self.data

    def save(self) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)
        self._mtime = os.path.getmtime(self.path)

    def reload_if_changed(self) -> bool:
        """配置文件被外部修改时自动重载，返回是否发生重载。"""
        try:
            if os.path.exists(self.path) and os.path.getmtime(self.path) != self._mtime:
                self.load()
                return True
        except (OSError, ValueError, json.JSONDecodeError):
            pass
        return False

    @property
    def rules(self) -> List[Dict[str, Any]]:
        return self.data["rules"]

    @property
    def frozen_folders(self) -> List[Dict[str, Any]]:
        return self.data.setdefault("frozen_folders", [])

    @property
    def guard(self) -> Dict[str, Any]:
        return self.data["guard"]

    def get_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        for r in self.rules:
            if r["id"] == rule_id or r["name"] == rule_id:
                return r
        return None

    def add_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        rule = copy.deepcopy(rule)
        rule.setdefault("id", uuid.uuid4().hex[:12])
        rule.setdefault("name", os.path.basename(str(rule.get("path", "未命名"))))
        rule.setdefault("enabled", True)
        rule.setdefault("backup_account", "")
        rule.setdefault("windows", [])
        rule.setdefault("freeze_after_minutes", None)
        rule.setdefault("recursive", None)
        rule.setdefault("allow_delete_in_window", True)
        rule.setdefault("lock_outside_window", True)
        validate_rule(rule)
        self.rules.append(rule)
        self.save()
        return rule

    def update_rule(self, rule_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
        rule = self.get_rule(rule_id)
        if rule is None:
            raise KeyError(f"未找到保护项：{rule_id}")
        merged = copy.deepcopy(rule)
        merged.update(patch)
        merged["id"] = rule["id"]
        validate_rule(merged)
        idx = self.rules.index(rule)
        self.rules[idx] = merged
        self.save()
        return merged

    def remove_rule(self, rule_id: str) -> None:
        rule = self.get_rule(rule_id)
        if rule is None:
            raise KeyError(f"未找到保护项：{rule_id}")
        self.rules.remove(rule)
        self.save()

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> Dict[str, Any]:
        return self.update_rule(rule_id, {"enabled": enabled})

    # ------------------------------------------------------------------ #
    # 一键冻结项
    # ------------------------------------------------------------------ #
    def get_frozen(self, key: str) -> Optional[Dict[str, Any]]:
        for e in self.frozen_folders:
            if key in (e["id"], e["name"], e["path"]):
                return e
        return None

    def add_frozen(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        entry = copy.deepcopy(entry)
        entry.setdefault("id", "fz_" + uuid.uuid4().hex[:10])
        entry.setdefault("name", os.path.basename(str(entry.get("path", "未命名"))))
        entry.setdefault("recursive", True)
        entry.setdefault("frozen", False)
        entry.setdefault("frozen_at", "")
        validate_frozen(entry)
        self.frozen_folders.append(entry)
        self.save()
        return entry

    def update_frozen(self, key: str, patch: Dict[str, Any]) -> Dict[str, Any]:
        entry = self.get_frozen(key)
        if entry is None:
            raise KeyError(f"未找到冻结项：{key}")
        merged = copy.deepcopy(entry)
        merged.update(patch)
        merged["id"] = entry["id"]
        validate_frozen(merged)
        idx = self.frozen_folders.index(entry)
        self.frozen_folders[idx] = merged
        self.save()
        return merged

    def remove_frozen(self, key: str) -> None:
        entry = self.get_frozen(key)
        if entry is None:
            raise KeyError(f"未找到冻结项：{key}")
        self.frozen_folders.remove(entry)
        self.save()

    # ------------------------------------------------------------------ #
    # 解冻复核（企业定制版）：口令 / 双人复核
    # ------------------------------------------------------------------ #
    @property
    def unfreeze_policy(self) -> Dict[str, Any]:
        return self.data.setdefault("unfreeze_policy", {
            "mode": "off", "admin_salt": "", "admin_hash": "",
            "reviewer_salt": "", "reviewer_hash": "",
        })

    def unfreeze_mode(self) -> str:
        return str(self.unfreeze_policy.get("mode") or "off")

    def unfreeze_mode_text(self) -> str:
        return UNFREEZE_MODE_TEXT.get(self.unfreeze_mode(), "未开启")

    def verify_policy_password(self, password: str, role: str = "admin") -> bool:
        """校验解冻复核口令（role=admin 管理员口令 / reviewer 复核人口令）。"""
        pol = self.unfreeze_policy
        salt = pol.get(f"{role}_salt", "")
        digest = pol.get(f"{role}_hash", "")
        return verify_secret(password, salt, digest)

    def set_unfreeze_policy(self, mode: str, admin_password: str = "",
                            reviewer_password: str = "") -> None:
        """设置解冻复核方式。开启口令/双人复核时必须同时给出口令（只保存加盐摘要）。"""
        mode = (mode or "off").strip().lower()
        if mode not in UNFREEZE_MODES:
            raise ValueError("解冻复核方式无效")
        if mode == "off":
            self.data["unfreeze_policy"] = {
                "mode": "off", "admin_salt": "", "admin_hash": "",
                "reviewer_salt": "", "reviewer_hash": "",
            }
        else:
            if len(admin_password or "") < 4:
                raise ValueError("管理员口令至少 4 位")
            a_salt, a_hash = make_secret(admin_password)
            r_salt = r_hash = ""
            if mode == "dual":
                if len(reviewer_password or "") < 4:
                    raise ValueError("复核人口令至少 4 位")
                if reviewer_password == admin_password:
                    raise ValueError("复核人口令不能与管理员口令相同（双人复核需两人各持一套）")
                r_salt, r_hash = make_secret(reviewer_password)
            self.data["unfreeze_policy"] = {
                "mode": mode, "admin_salt": a_salt, "admin_hash": a_hash,
                "reviewer_salt": r_salt, "reviewer_hash": r_hash,
            }
        self.save()
