# -*- coding: utf-8 -*-
"""凌动文件夹守护神 - 守护引擎、固化状态机与一键冻结。

两条相互独立的保护线：

A. 定时保护（备份窗口）
   窗口内：目录允许创建/删除子项；文件在最后写入 N 分钟内可读写，
           超过 N 分钟自动「固化」为只读 + 禁止改权限/写属性 + 保留删除权限。
   窗口外：目录与文件全部锁定为只读，禁止新建、删除、改写。

B. 一键冻结（永久只读，无时间限制）
   冻结后文件夹及全部子项只读、禁止新建/改写/删除，但允许读取与复制；
   解冻后按快照完整还原原始 NTFS 权限，恢复正常使用。

任意时刻：可加入保护 / 取消保护；同一路径不允许同时被两种模式管理。

企业定制版能力：
  · 解冻复核：解冻前校验管理员口令（口令复核），或再校验复核人口令（双人复核）
  · 保护自身：config.json 与 state/ 快照在 state/_vault 保存受保护副本（只读锁定），
    快照被删除或篡改时自动从副本恢复
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from config import (APP_NAME, APP_NAME_EN_FULL, BASE_DIR, CUSTOMIZE_NOTE,
                    OFFICIAL_SITE, STATE_DIR, SUPPORT_PHONE, ConfigManager)
from ntfs_acl import (FILE_ATTRIBUTE_READONLY, AclError, NtfsAclEngine,
                      filesystem_name, get_attributes, get_sddl, is_admin,
                      iter_entries, ntfs_unsupported_reason, set_readonly)
from schedule import describe_windows, in_any_window, next_window_start

TASK_NAME = APP_NAME
# 历史版本使用过的计划任务名，注册自启时一并清理，避免新旧守护同时运行
LEGACY_TASK_NAMES = ("凌动文件夹保护助手", "灵动文件夹保护工具")

# 保护自身：config.json 与 state/ 快照的受保护副本目录
VAULT_DIR = os.path.join(STATE_DIR, "_vault")
VAULT_MANIFEST = "manifest.json"
VAULT_LOCK_META = os.path.join(STATE_DIR, "_vault_lock.json")
VAULT_ORIG_ACL = os.path.join(STATE_DIR, "_vault_original_acl.json")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


class _CallbackHandler(logging.Handler):
    def __init__(self, callback: Callable[[str], None]):
        super().__init__()
        self.callback = callback

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.callback(self.format(record))
        except Exception:
            pass


@dataclass
class RuleState:
    rule_id: str
    protected: bool = False
    mode: str = "unprotected"         # unprotected | locked | window
    baseline: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    last_full_verify: float = 0.0
    last_check: float = 0.0
    last_error: str = ""


class GuardEngine:
    """后台守护引擎，负责 ACL 应用、自动固化、完整性巡检。"""

    def __init__(self, config: ConfigManager, log_callback: Optional[Callable[[str], None]] = None):
        self.cfg = config
        self.log_callback = log_callback
        self.running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._states: Dict[str, RuleState] = {}
        self._engines: Dict[str, NtfsAclEngine] = {}
        self._lock = threading.RLock()
        self._frozen_cache: Dict[str, Dict[str, Any]] = {}
        self._frozen_last_verify: float = 0.0
        # 保护自身（受保护副本）运行摘要
        self._vault_mutex = threading.RLock()
        self.selfprotect: Dict[str, Any] = {
            "ready": False, "locked": False, "files": 0,
            "restored": 0, "last_check": 0.0, "last_event": "",
        }
        self.logger = self._setup_logger()

    def _setup_logger(self) -> logging.Logger:
        logger = logging.getLogger("lingdong_guard")
        logger.setLevel(logging.INFO)
        logger.handlers.clear()
        logger.propagate = False
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
        log_file = self.cfg.guard.get("log_file", "logs/guard.log")
        if not os.path.isabs(log_file):
            log_file = os.path.join(BASE_DIR, log_file)
        try:
            os.makedirs(os.path.dirname(log_file), exist_ok=True)
            fh = logging.FileHandler(log_file, encoding="utf-8")
            fh.setFormatter(fmt)
            logger.addHandler(fh)
        except OSError:
            pass
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        logger.addHandler(sh)
        if self.log_callback:
            ch = _CallbackHandler(lambda msg: self.log_callback(msg))
            ch.setFormatter(fmt)
            logger.addHandler(ch)
        logger.info("=" * 68)
        logger.info("%s %s（%s）已启动", APP_NAME, self.cfg.data["app"].get("version", ""), APP_NAME_EN_FULL)
        logger.info("%s", CUSTOMIZE_NOTE)
        logger.info("技术支持：%s（手机微信同号） | 官方网站：%s", SUPPORT_PHONE, OFFICIAL_SITE)
        logger.info("当前权限：%s | 运行平台：%s",
                    "管理员（可以保护文件夹）" if is_admin() else "普通权限（无法修改文件夹权限）",
                    sys.platform)
        logger.info("=" * 68)
        return logger

    @staticmethod
    def _is_admin_safe() -> bool:
        try:
            return bool(is_admin())
        except Exception:
            return False

    def _engine(self, rule: Dict[str, Any]) -> NtfsAclEngine:
        key = (rule.get("backup_account") or "").strip()
        if key not in self._engines:
            self._engines[key] = NtfsAclEngine(
                key, use_readonly_attr=bool(self.cfg.guard.get("use_readonly_attr", False))
            )
        return self._engines[key]

    def _state(self, rule_id: str) -> RuleState:
        if rule_id not in self._states:
            self._states[rule_id] = RuleState(rule_id=rule_id)
        return self._states[rule_id]

    def _state_file(self, rule_id: str) -> str:
        return os.path.join(STATE_DIR, f"{rule_id}_original_acl.json")

    # ------------------------------------------------------------------ #
    # 加入 / 取消保护
    # ------------------------------------------------------------------ #
    def protect_rule(self, rule: Dict[str, Any]) -> bool:
        """加入保护：保存原始 ACL 并立即应用当前时段策略。"""
        state = self._state(rule["id"])
        path = os.path.abspath(rule["path"])
        if not os.path.exists(path):
            state.last_error = f"目录不存在：{path}"
            self.logger.error("[%s] %s", rule["name"], state.last_error)
            return False
        fs = filesystem_name(path)
        if fs and fs.upper() != "NTFS":
            state.last_error = f"目标卷不是 NTFS（{fs}），无法应用 NTFS 权限保护"
            self.logger.error("[%s] %s", rule["name"], state.last_error)
            return False
        hit = self._conflicting_frozen(path)
        if hit:
            state.last_error = (f"该文件夹当前处于一键冻结状态（{hit['name']}），"
                                "请先解冻后再加入定时保护")
            self.logger.error("[%s] %s", rule["name"], state.last_error)
            return False
        try:
            engine = self._engine(rule)
            engine.snapshot_original(path, self._is_recursive(rule), self._state_file(rule["id"]))
            self._vault_sync_file(os.path.basename(self._state_file(rule["id"])))
            state.protected = True
            state.baseline.clear()
            state.last_error = ""
            self.apply_rule(rule, force=True)
            self.logger.info("[%s] 已加入保护：备份窗口外文件夹为只读，窗口内允许备份程序写入（%s）",
                             rule["name"], path)
            return True
        except Exception as exc:
            state.last_error = str(exc)
            self.logger.error("[%s] 加入保护没有成功：%s", rule["name"], exc)
            return False

    def unprotect_rule(self, rule: Dict[str, Any]) -> bool:
        """取消保护：按保护前快照还原所有子项 ACL 与只读属性。"""
        state = self._state(rule["id"])
        try:
            engine = self._engine(rule)
            count = engine.restore_original(self._state_file(rule["id"]))
            state.protected = False
            state.mode = "unprotected"
            state.baseline.clear()
            state.last_error = ""
            sf = self._state_file(rule["id"])
            if os.path.exists(sf):
                os.remove(sf)
            self._vault_remove_file(os.path.basename(sf))
            self.logger.info("[%s] 已取消保护，文件夹恢复为原来的权限（共还原 %d 项）：%s",
                             rule["name"], count, rule["path"])
            return True
        except Exception as exc:
            state.last_error = str(exc)
            self.logger.error("[%s] 取消保护没有成功：%s", rule["name"], exc)
            return False

    def unprotect_all(self) -> None:
        for rule in self.cfg.rules:
            if self._state(rule["id"]).protected:
                self.unprotect_rule(rule)

    def freeze_all_immediate(self) -> List[Tuple[str, bool]]:
        """立刻固化全部已加入保护的定时任务（等价命令行 freeze --immediate）。"""
        results: List[Tuple[str, bool]] = []
        for rule in self.cfg.rules:
            st = self._state(rule["id"])
            if not rule.get("enabled", True) or not st.protected:
                continue
            rule_now = dict(rule)
            rule_now["freeze_after_minutes"] = 0
            try:
                self.apply_rule(rule_now, force=True)
                results.append((rule["name"], True))
            except Exception as exc:
                st.last_error = str(exc)
                results.append((rule["name"], False))
        if results:
            self.logger.info("已执行「立即固化」：%s",
                             "、".join(f"{n}（{'完成' if ok else '失败'}）" for n, ok in results))
        else:
            self.logger.info("已执行「立即固化」：当前没有已加入保护的定时任务")
        return results

    # ------------------------------------------------------------------ #
    # 一键冻结 / 解冻（永久只读，无时间限制）
    # ------------------------------------------------------------------ #
    def _frozen_state_file(self, fid: str) -> str:
        return os.path.join(STATE_DIR, f"frozen_{fid}_original_acl.json")

    def _load_json(self, path: str) -> Dict[str, Any]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_json(self, path: str, data: Dict[str, Any]) -> None:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
        # 状态/快照文件更新后同步一份到受保护副本（state/_vault）
        if os.path.normcase(os.path.dirname(os.path.abspath(path))) == os.path.normcase(STATE_DIR):
            self._vault_sync_file(os.path.basename(path))

    def _frozen_cache_entry(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """读取并缓存冻结快照摘要（条目数、冻结时间）。"""
        fid = entry["id"]
        sf = self._frozen_state_file(fid)
        if not os.path.exists(sf):
            self._frozen_cache.pop(fid, None)
            return {}
        try:
            mtime = os.path.getmtime(sf)
        except OSError:
            return {}
        cached = self._frozen_cache.get(fid)
        if cached and cached.get("mtime") == mtime:
            return cached
        data = self._load_json(sf)
        info = {
            "mtime": mtime,
            "count": len(data.get("items", [])),
            "created_at": data.get("created_at", ""),
            "frozen_at": data.get("frozen_at", ""),
        }
        self._frozen_cache[fid] = info
        return info

    def is_frozen(self, entry: Dict[str, Any]) -> bool:
        """以快照文件为准判断冻结项当前是否处于冻结态。"""
        return os.path.exists(self._frozen_state_file(entry["id"]))

    def _norm_path(self, path: str) -> str:
        return os.path.normcase(os.path.abspath(path))

    def _paths_overlap(self, a: str, b: str) -> bool:
        a, b = self._norm_path(a), self._norm_path(b)
        return a == b or a.startswith(b + os.sep) or b.startswith(a + os.sep)

    def _conflicting_rule(self, path: str) -> Optional[Dict[str, Any]]:
        """查找与给定文件夹相同或互相包含的已启用定时保护项。"""
        for rule in self.cfg.rules:
            if not rule.get("enabled", True):
                continue
            if self._paths_overlap(path, rule.get("path", "")):
                return rule
        return None

    def _conflicting_frozen(self, path: str) -> Optional[Dict[str, Any]]:
        """查找与给定文件夹相同或互相包含、且当前已冻结的冻结项。"""
        for entry in self.cfg.frozen_folders:
            if self.is_frozen(entry) and self._paths_overlap(path, entry.get("path", "")):
                return entry
        return None

    def freeze_folder(self, entry: Dict[str, Any]) -> Tuple[bool, str]:
        """一键冻结文件夹：只读、禁止删除、允许复制，不受时间段限制。

        冻结前自动保存原始 NTFS 权限快照；解冻时据此完整还原。
        """
        path = os.path.abspath(entry.get("path", ""))
        name = entry.get("name") or os.path.basename(path) or path
        if not is_admin():
            return False, "需要管理员权限，请以管理员身份运行本工具"
        if not os.path.isdir(path):
            return False, f"文件夹不存在：{path}"
        fs = filesystem_name(path)
        if fs and fs.upper() != "NTFS":
            return False, f"目标卷不是 NTFS（{fs}），无法应用冻结保护"
        hit = self._conflicting_rule(path)
        if hit:
            return False, (f"该文件夹正由定时保护任务「{hit['name']}」管理，"
                           "请先取消那个任务保护，再执行冻结")
        for other in self.cfg.frozen_folders:
            if other["id"] == entry["id"]:
                continue
            if self.is_frozen(other) and self._paths_overlap(path, other.get("path", "")):
                return False, (f"该文件夹与已冻结的「{other['name']}」路径重叠（相同或互相包含），"
                               "请先解冻后再冻结，避免权限快照相互覆盖")
        engine = self._engine({})
        recursive = bool(entry.get("recursive", True))
        sf = self._frozen_state_file(entry["id"])
        try:
            entries = iter_entries(path, recursive)
            if not os.path.exists(sf):
                engine.snapshot_original(path, recursive, sf)
                self._vault_sync_file(os.path.basename(sf))
            else:
                # 重复冻结：若条目覆盖范围变化，补录新纳入子项的原始权限
                data = self._load_json(sf)
                known = {os.path.normcase(it["path"]) for it in data.get("items", [])}
                added = 0
                for p in entries:
                    if os.path.normcase(p) not in known:
                        data.setdefault("items", []).append({
                            "path": p, "sddl": get_sddl(p), "attrs": get_attributes(p),
                        })
                        added += 1
                if added:
                    self._save_json(sf, data)

            # 自底向上应用：先子项后父目录，避免父目录继承传播覆盖子项
            order = sorted(entries, key=lambda p: (p.count(os.sep), len(p)), reverse=True)
            frozen_sddl: Dict[str, str] = {}
            errors: List[str] = []
            for p in order:
                try:
                    engine.apply(p, "hard_freeze", allow_delete=False)
                    frozen_sddl[p] = get_sddl(p)
                except Exception as exc:
                    errors.append(f"{p}: {exc}")

            data = self._load_json(sf)
            data["frozen_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            data["frozen_sddl"] = frozen_sddl
            data["recursive"] = recursive
            self._save_json(sf, data)
            self._frozen_cache.pop(entry["id"], None)

            if errors:
                msg = f"部分条目冻结失败（{len(errors)} 项），首个错误：{errors[0]}"
                self.logger.error("[%s] %s", name, msg)
                return False, msg
            self.logger.info("[%s] 已一键冻结：只读、不能删除、可以复制，共 %d 项（%s）",
                             name, len(frozen_sddl), path)
            return True, f"已冻结「{name}」：只读、禁止删除、允许复制（共 {len(frozen_sddl)} 项）"
        except Exception as exc:
            self.logger.error("[%s] 冻结没有成功：%s", name, exc)
            return False, f"冻结失败：{exc}"

    def unfreeze_folder(self, entry: Dict[str, Any], admin_password: str = "",
                        reviewer_password: str = "") -> Tuple[bool, str]:
        """解冻文件夹：按冻结前快照完整还原原始 NTFS 权限。

        若在「解冻复核」中开启了口令复核或双人复核，需先通过口令校验：
          · password：校验管理员口令
          · dual    ：同时校验管理员口令与复核人口令
        """
        path = os.path.abspath(entry.get("path", ""))
        name = entry.get("name") or os.path.basename(path) or path
        if not is_admin():
            return False, "需要管理员权限，请以管理员身份运行本工具"
        sf = self._frozen_state_file(entry["id"])
        if not os.path.exists(sf):
            return False, "该文件夹当前未冻结，无需解冻"
        ok, why = self._check_unfreeze_auth(admin_password, reviewer_password)
        if not ok:
            self.logger.warning("[%s] 解冻被拦下：%s", name, why)
            return False, why
        engine = self._engine({})
        try:
            count = engine.restore_original(sf)
            os.remove(sf)
            self._frozen_cache.pop(entry["id"], None)
            self._vault_remove_file(os.path.basename(sf))
            mode = self.cfg.unfreeze_mode()
            via = {"password": "（已通过管理员口令复核）", "dual": "（已通过双人复核）"}.get(mode, "")
            self.logger.info("[%s] 已解冻，文件夹恢复为原来的权限（共还原 %d 项）%s：%s",
                             name, count, via, path)
            return True, f"已解冻「{name}」，已还原 {count} 项原始权限"
        except Exception as exc:
            self.logger.error("[%s] 解冻没有成功：%s", name, exc)
            return False, f"解冻失败：{exc}"

    def _check_unfreeze_auth(self, admin_password: str, reviewer_password: str) -> Tuple[bool, str]:
        """按当前解冻复核策略校验口令，返回 (是否通过, 未通过原因)。"""
        mode = self.cfg.unfreeze_mode()
        if mode == "off":
            return True, ""
        if mode == "password":
            if not (admin_password or "").strip():
                return False, "已开启解冻复核：请输入管理员口令后再解冻"
            if not self.cfg.verify_policy_password(admin_password, "admin"):
                return False, "管理员口令不正确，已取消解冻"
            return True, ""
        if mode == "dual":
            if not (admin_password or "").strip():
                return False, "已开启双人复核：请输入管理员口令"
            if not self.cfg.verify_policy_password(admin_password, "admin"):
                return False, "管理员口令不正确，已取消解冻"
            if not (reviewer_password or "").strip():
                return False, "双人复核需要第二位复核人输入复核人口令"
            if not self.cfg.verify_policy_password(reviewer_password, "reviewer"):
                return False, "复核人口令不正确，已取消解冻"
            return True, ""
        return False, "解冻复核配置无效，请重新设置解冻复核"

    def frozen_status(self) -> List[Dict[str, Any]]:
        """返回全部冻结项的当前状态（GUI / CLI 用）。"""
        self.cfg.reload_if_changed()
        out = []
        for entry in self.cfg.frozen_folders:
            info = self._frozen_cache_entry(entry)
            frozen = bool(info)
            out.append({
                "id": entry["id"],
                "name": entry["name"],
                "path": entry["path"],
                "recursive": bool(entry.get("recursive", True)),
                "frozen": frozen,
                "frozen_at": info.get("frozen_at") or info.get("created_at", "") if frozen else "",
                "managed_items": info.get("count", 0) if frozen else 0,
                "status_text": "已冻结（只读 · 禁止删除 · 可复制）" if frozen else "未冻结（正常读写）",
            })
        return out

    def _verify_frozen(self) -> None:
        """巡检已冻结文件夹：发现 ACL 被篡改立即修复并告警。"""
        interval = min(60.0, float(self.cfg.guard.get("full_verify_interval_seconds", 180) or 60))
        now = time.time()
        if now - self._frozen_last_verify < interval:
            return
        self._frozen_last_verify = now
        if not is_admin():
            return
        auto_repair = bool(self.cfg.guard.get("auto_repair_acl", True))
        for entry in self.cfg.frozen_folders:
            sf = self._frozen_state_file(entry["id"])
            if not os.path.exists(sf):
                continue
            data = self._load_json(sf)
            expected = data.get("frozen_sddl") or {}
            if not expected:
                continue
            engine = self._engine({})
            fixed = 0
            missing: List[str] = []
            for p, sddl in expected.items():
                if not os.path.exists(p):
                    missing.append(p)
                    continue
                try:
                    actual = get_sddl(p)
                except Exception:
                    actual = ""
                if actual != sddl:
                    self.logger.warning("[%s] 注意：冻结权限被改动了：%s（%s）",
                                        entry["name"], p, "正在自动修复" if auto_repair else "仅提醒")
                    if auto_repair:
                        try:
                            engine.apply(p, "hard_freeze", allow_delete=False)
                            data["frozen_sddl"][p] = get_sddl(p)
                            fixed += 1
                        except Exception as exc:
                            self.logger.error("修复冻结权限没有成功 %s：%s", p, exc)
            if fixed:
                self._save_json(sf, data)
                self._desktop_alert(f"{entry['name']}\n检测到冻结文件夹的权限被改动，已自动修复。")
            for p in missing:
                self.logger.warning("[%s] 冻结期间文件不见了：%s", entry["name"], p)
                self._desktop_alert(f"{entry['name']}\n检测到冻结中的文件不见了：\n{p}")

    # ------------------------------------------------------------------ #
    # 保护自身：config.json 与 state/ 快照的受保护副本（state/_vault）
    # ------------------------------------------------------------------ #
    def _vault_path(self, name: str = "") -> str:
        return os.path.join(VAULT_DIR, name) if name else VAULT_DIR

    def _state_snapshot_names(self) -> List[str]:
        names: List[str] = []
        try:
            for f in os.listdir(STATE_DIR):
                if f.endswith(".json") and not f.startswith("_"):
                    names.append(f)
        except OSError:
            pass
        return sorted(names)

    def _vault_read_manifest(self) -> Dict[str, Any]:
        try:
            with open(self._vault_path(VAULT_MANIFEST), "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _vault_write_manifest(self, files: Dict[str, Dict[str, Any]]) -> None:
        os.makedirs(VAULT_DIR, exist_ok=True)
        data = {"updated_at": time.strftime("%Y-%m-%d %H:%M:%S"), "files": files}
        with open(self._vault_path(VAULT_MANIFEST), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    @staticmethod
    def _copy_file(src: str, dst: str) -> None:
        tmp = dst + ".tmp"
        shutil.copyfile(src, tmp)
        os.replace(tmp, dst)

    def _vault_lock(self) -> bool:
        """把受保护副本目录锁定为只读、禁删（仅管理员可改 DACL）。"""
        if not is_admin() or not os.path.isdir(VAULT_DIR):
            return False
        try:
            engine = self._engine({})
            entries = iter_entries(VAULT_DIR, True)
            # 重新记录解锁状态下的原始权限（含新加入的文件），供下次解锁
            if os.path.exists(VAULT_ORIG_ACL):
                os.remove(VAULT_ORIG_ACL)
            engine.snapshot_original(VAULT_DIR, True, VAULT_ORIG_ACL)
            order = sorted(entries, key=lambda p: (p.count(os.sep), len(p)), reverse=True)
            sddl: Dict[str, str] = {}
            for p in order:
                engine.apply(p, "hard_freeze", allow_delete=False)
                sddl[p] = get_sddl(p)
            with open(VAULT_LOCK_META, "w", encoding="utf-8") as f:
                json.dump({"locked": True,
                           "locked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                           "sddl": sddl}, f, ensure_ascii=False, indent=2)
            self.selfprotect["locked"] = True
            return True
        except Exception as exc:
            self.logger.warning("受保护副本的只读锁定没有完成：%s", exc)
            return False

    def _vault_unlock(self) -> bool:
        """暂时恢复受保护副本目录的原始权限，供本工具更新副本内容。"""
        if not os.path.exists(VAULT_LOCK_META):
            self.selfprotect["locked"] = False
            return True
        try:
            self._engine({}).restore_original(VAULT_ORIG_ACL)
            self.selfprotect["locked"] = False
            return True
        except Exception as exc:
            self.logger.warning("受保护副本解锁没有完成：%s", exc)
            return False

    def _vault_sync_all(self) -> None:
        """把 config.json 与全部 state 快照同步进受保护副本，并保持副本只读锁定。"""
        with self._vault_mutex:
            try:
                if is_admin():
                    self._vault_unlock()
                os.makedirs(VAULT_DIR, exist_ok=True)
                live = set(self._state_snapshot_names())
                keep = live | {"config.json", VAULT_MANIFEST}
                for f in os.listdir(VAULT_DIR):
                    if f not in keep:
                        try:
                            os.remove(self._vault_path(f))
                        except OSError:
                            pass
                files: Dict[str, Dict[str, Any]] = {}
                for name in sorted(live):
                    src = os.path.join(STATE_DIR, name)
                    dst = self._vault_path(name)
                    if not os.path.exists(dst) or _sha256_file(src) != _sha256_file(dst):
                        self._copy_file(src, dst)
                    files[name] = {"sha256": _sha256_file(dst), "size": os.path.getsize(dst)}
                if os.path.isfile(self.cfg.path):
                    dst = self._vault_path("config.json")
                    if not os.path.exists(dst) or _sha256_file(self.cfg.path) != _sha256_file(dst):
                        self._copy_file(self.cfg.path, dst)
                    files["config.json"] = {"sha256": _sha256_file(dst),
                                            "size": os.path.getsize(dst)}
                self._vault_write_manifest(files)
                self.selfprotect.update({"ready": True, "files": len(files)})
                if is_admin():
                    self._vault_lock()
            except Exception as exc:
                self.logger.warning("受保护副本更新没有完成：%s", exc)

    def _vault_sync_file(self, name: str) -> None:
        """把单个快照/配置文件同步到受保护副本（自动解锁 → 写入 → 重新锁定）。"""
        if not name:
            return
        with self._vault_mutex:
            try:
                src = self.cfg.path if name == "config.json" else os.path.join(STATE_DIR, name)
                if not os.path.isfile(src):
                    return
                if is_admin():
                    self._vault_unlock()
                os.makedirs(VAULT_DIR, exist_ok=True)
                dst = self._vault_path(name)
                if not os.path.exists(dst) or _sha256_file(src) != _sha256_file(dst):
                    self._copy_file(src, dst)
                manifest = self._vault_read_manifest()
                files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
                files[name] = {"sha256": _sha256_file(dst), "size": os.path.getsize(dst)}
                # 首次建立副本时，把 config.json 一并纳入
                if "config.json" not in files and os.path.isfile(self.cfg.path):
                    cdst = self._vault_path("config.json")
                    if not os.path.exists(cdst):
                        self._copy_file(self.cfg.path, cdst)
                    files["config.json"] = {"sha256": _sha256_file(cdst),
                                            "size": os.path.getsize(cdst)}
                self._vault_write_manifest(files)
                self.selfprotect.update({"ready": True, "files": len(files)})
                if is_admin():
                    self._vault_lock()
            except Exception as exc:
                self.logger.warning("受保护副本同步没有完成（%s）：%s", name, exc)

    def _vault_remove_file(self, name: str) -> None:
        """快照正常删除（取消保护/解冻）后，同步移除副本中的对应文件。"""
        with self._vault_mutex:
            try:
                if is_admin():
                    self._vault_unlock()
                dst = self._vault_path(name)
                if os.path.exists(dst):
                    os.remove(dst)
                manifest = self._vault_read_manifest()
                files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
                files.pop(name, None)
                if os.path.isdir(VAULT_DIR):
                    self._vault_write_manifest(files)
                self.selfprotect["files"] = len(files)
                if is_admin() and os.path.isdir(VAULT_DIR):
                    self._vault_lock()
            except Exception as exc:
                self.logger.warning("受保护副本移除条目没有完成（%s）：%s", name, exc)

    def _vault_restore_file(self, name: str) -> bool:
        """用受保护副本覆盖/恢复 live 文件。"""
        mirror = self._vault_path(name)
        if not os.path.isfile(mirror):
            return False
        target = self.cfg.path if name == "config.json" else os.path.join(STATE_DIR, name)
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            self._copy_file(mirror, target)
            return True
        except Exception as exc:
            self.logger.error("从受保护副本恢复 %s 没有成功：%s", name, exc)
            return False

    def _verify_vault_lock(self) -> None:
        """检查受保护副本是否被解除只读锁定，被解除则立即重新锁定。"""
        if not is_admin() or not os.path.isdir(VAULT_DIR):
            return
        try:
            with open(VAULT_LOCK_META, "r", encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            meta = {}
        expected = (meta.get("sddl") or {}).get(os.path.abspath(VAULT_DIR), "")
        try:
            actual = get_sddl(VAULT_DIR)
        except Exception:
            actual = ""
        if not expected or actual != expected:
            self.logger.warning("（自保护）受保护副本的只读锁定被解除，正在重新锁定")
            self._vault_lock()

    def _selfprotect_check(self) -> None:
        """保护自身巡检：快照被删/被改→从受保护副本恢复；config 被删→恢复，被改→同步副本。"""
        with self._vault_mutex:
            try:
                manifest = self._vault_read_manifest()
                files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
                if not os.path.isdir(VAULT_DIR) or not files:
                    self._vault_sync_all()
                    self.selfprotect["last_check"] = time.time()
                    return
                restored: List[str] = []
                # 1) 快照：以受保护副本为准
                for name, meta in list(files.items()):
                    if name == "config.json":
                        continue
                    live = os.path.join(STATE_DIR, name)
                    want = (meta or {}).get("sha256", "")
                    if not os.path.isfile(self._vault_path(name)):
                        if os.path.isfile(live):
                            self._vault_sync_file(name)   # 副本丢了，用 live 补回
                        continue
                    if not os.path.isfile(live) or _sha256_file(live) != want:
                        what = "被删除" if not os.path.isfile(live) else "被改动"
                        if self._vault_restore_file(name):
                            restored.append(name)
                            self.logger.warning("（自保护）原始权限快照 %s %s，已自动从受保护副本恢复", name, what)
                # 2) config.json：被删→恢复；被改→以新配置为准同步副本
                live_cfg = self.cfg.path
                cfg_dst = self._vault_path("config.json")
                want_cfg = (files.get("config.json") or {}).get("sha256", "")
                if os.path.exists(cfg_dst):
                    if not os.path.isfile(live_cfg):
                        if self._vault_restore_file("config.json"):
                            restored.append("config.json")
                            self.logger.warning("（自保护）配置文件 config.json 不见了，已自动从受保护副本恢复")
                    elif want_cfg and _sha256_file(live_cfg) != want_cfg:
                        self.logger.info("（自保护）config.json 有新的修改，已同步到受保护副本")
                        self._vault_sync_file("config.json")
                # 3) 新增快照补录进副本
                known = self._vault_read_manifest().get("files") or {}
                for name in self._state_snapshot_names():
                    if name not in known:
                        self._vault_sync_file(name)
                # 4) 副本只读锁定是否还在
                self._verify_vault_lock()
                if restored:
                    self.selfprotect["restored"] = int(self.selfprotect.get("restored", 0)) + len(restored)
                    self.selfprotect["last_event"] = (
                        time.strftime("%H:%M:%S") + " 恢复了 " + "、".join(restored)
                    )
                    self._desktop_alert(
                        "检测到保护快照/配置文件被删除或改动，\n已自动从受保护副本恢复：\n"
                        + "\n".join(restored)
                    )
                self.selfprotect["last_check"] = time.time()
            except Exception as exc:
                self.logger.error("自保护检查异常：%s", exc)

    # ------------------------------------------------------------------ #
    # 核心巡检
    # ------------------------------------------------------------------ #
    def _is_recursive(self, rule: Dict[str, Any]) -> bool:
        val = rule.get("recursive")
        return bool(self.cfg.guard.get("recursive", True) if val is None else val)

    def _freeze_minutes(self, rule: Dict[str, Any]) -> float:
        val = rule.get("freeze_after_minutes")
        if val is None:
            val = self.cfg.guard.get("freeze_after_minutes", 10)
        return float(val)

    def _desired_mode(self, path: str, is_dir: bool, in_window: bool,
                      freeze_minutes: float, now_ts: float) -> str:
        if not in_window:
            return "locked"
        if is_dir:
            return "window_dir"
        try:
            st = os.stat(path)
            age_minutes = (now_ts - st.st_mtime) / 60.0
        except OSError:
            return "frozen"
        return "writable" if age_minutes <= freeze_minutes else "frozen"

    def apply_rule(self, rule: Dict[str, Any], force: bool = False) -> None:
        """按当前时间与配置对单个保护项应用 ACL 策略。"""
        state = self._state(rule["id"])
        if not state.protected:
            return
        path = os.path.abspath(rule["path"])
        engine = self._engine(rule)
        allow_delete = bool(rule.get("allow_delete_in_window", True))
        lock_outside = bool(rule.get("lock_outside_window", True))
        recursive = self._is_recursive(rule)
        freeze_minutes = self._freeze_minutes(rule)
        in_window, _ = in_any_window(rule.get("windows", []))
        now_ts = time.time()
        prev_mode = state.mode
        target_mode = "window" if in_window else "locked"
        state.mode = target_mode
        if prev_mode in ("window", "locked") and prev_mode != target_mode:
            if target_mode == "window":
                self.logger.info("[%s] 备份窗口开始了：允许备份程序写入新文件，静置超过 %g 分钟自动固化为只读",
                                 rule["name"], freeze_minutes)
            else:
                self.logger.info("[%s] 备份窗口结束了：文件夹已锁定为只读，禁止新建、改写、删除",
                                 rule["name"])

        try:
            entries = iter_entries(path, recursive)
        except Exception as exc:
            state.last_error = str(exc)
            self.logger.error("[%s] 枚举目录失败：%s", rule["name"], exc)
            return

        current = set(entries)
        first_run = not state.baseline  # 首次加入保护，现有文件均为存量，不视为异常新增
        # 检测新出现的未托管对象：首次保护/窗口内为正常，窗口外为异常告警
        for p in current - set(state.baseline):
            if first_run or in_window:
                self.logger.info("[%s] 发现新文件，纳入保护范围：%s", rule["name"], p)
            else:
                self.logger.warning("[%s] 注意：锁定期间出现了新文件：%s", rule["name"], p)
                self._desktop_alert(f"{rule['name']}\n锁定期间发现新建文件：\n{p}")
                if self.cfg.guard.get("auto_quarantine_new_files", False):
                    self._quarantine(p)

        desired_modes: Dict[str, str] = {}
        for p in entries:
            is_dir = os.path.isdir(p)
            if not in_window and not lock_outside:
                # 窗口外且关闭全锁定时仅固化已有文件（保留删除权限）
                mode = "window_dir" if is_dir else "frozen"
            else:
                mode = self._desired_mode(p, is_dir, in_window, freeze_minutes, now_ts)
            desired_modes[p] = mode

        # 全量 ACL 校验周期：比对 SDDL，发现被篡改立即修复
        do_verify = force or (now_ts - state.last_full_verify >=
                              float(self.cfg.guard.get("full_verify_interval_seconds", 180)))
        if do_verify:
            state.last_full_verify = now_ts

        changed = 0
        repaired = 0
        # 自底向上应用：先显式设置每个子项（PROTECTED），最后设置父目录。
        # 否则父目录受保护 DACL 带 (OI)(CI) 传播时会覆盖/清空子项，导致子项无法再写入 ACL。
        apply_order = sorted(desired_modes, key=lambda p: (p.count(os.sep), len(p)), reverse=True)
        for p in apply_order:
            mode = desired_modes[p]
            rec = state.baseline.get(p)
            reason = ""
            if rec is None:
                reason = "new"
            elif rec["mode"] != mode:
                reason = "mode"
            elif do_verify:
                try:
                    if get_sddl(p) != rec["sddl"]:
                        reason = "tampered"
                except Exception:
                    reason = "tampered"
            elif (self._engine(rule).use_readonly_attr and mode in ("locked", "frozen")
                  and not (get_attributes(p) & FILE_ATTRIBUTE_READONLY)):
                reason = "attr"

            if not reason:
                # 更新 mtime 记录（用于文件完整性检测）
                if not os.path.isdir(p):
                    try:
                        rec["mtime"] = os.stat(p).st_mtime
                    except OSError:
                        pass
                continue

            if reason == "tampered":
                auto_repair = bool(self.cfg.guard.get("auto_repair_acl", True))
                self.logger.warning("[%s] 注意：权限被改动了：%s（%s）",
                                    rule["name"], p, "正在自动修复" if auto_repair else "仅提醒，不自动修复")
                self._desktop_alert(f"{rule['name']}\n检测到文件权限被改动：\n{p}")
                if not auto_repair:
                    continue

            try:
                engine.apply(p, mode, allow_delete)
                sddl = get_sddl(p)
                state.baseline[p] = {
                    "mode": mode,
                    "sddl": sddl,
                    "mtime": os.stat(p).st_mtime,
                    "size": os.stat(p).st_size,
                }
                changed += 1
                if reason == "tampered":
                    repaired += 1
                    self.logger.info("[%s] 权限已自动修复：%s", rule["name"], p)
                elif reason == "mode":
                    if mode == "frozen":
                        self.logger.info("[%s] 文件已固化为只读（超过 %g 分钟没有改动）：%s",
                                         rule["name"], freeze_minutes, p)
                    elif mode == "writable":
                        self.logger.debug("[%s] 写入中：%s", rule["name"], p)
            except Exception as exc:
                state.last_error = str(exc)
                self.logger.error("[%s] 设置权限没有成功 %s：%s", rule["name"], p, exc)

        # 检测原有文件被删除或内容变更（勒索加密特征）
        self._check_integrity(rule, current, desired_modes)
        state.last_check = now_ts

        if changed:
            self.logger.debug("[%s] 本轮更新 %d 项（修复 %d 项），模式=%s",
                              rule["name"], changed, repaired, target_mode)

    def _quarantine(self, path: str) -> None:
        """将窗口外出现的意外文件移动到隔离目录。"""
        try:
            qdir = os.path.join(STATE_DIR, "quarantine")
            os.makedirs(qdir, exist_ok=True)
            dest = os.path.join(qdir, f"{int(time.time())}_{os.path.basename(path)}")
            shutil.move(path, dest)
            self.logger.warning("已隔离意外文件：%s -> %s", path, dest)
        except Exception as exc:
            self.logger.error("隔离失败 %s：%s", path, exc)

    def _check_integrity(self, rule: Dict[str, Any], current: set,
                         desired_modes: Dict[str, str]) -> None:
        state = self._state(rule["id"])
        mirror = self.cfg.guard.get("mirror_path", "")
        for p, rec in list(state.baseline.items()):
            if p in current:
                if os.path.isdir(p) or desired_modes.get(p) not in ("frozen", "locked"):
                    continue  # 正在写入的文件不判为异常
                try:
                    st = os.stat(p)
                    if st.st_size != rec["size"] or abs(st.st_mtime - rec["mtime"]) > 1:
                        self.logger.warning("[%s] 注意：文件内容出现异常变化：%s", rule["name"], p)
                        self._desktop_alert(f"{rule['name']}\n检测到文件内容异常变化：\n{p}")
                        self._restore_from_mirror(p, mirror, rule)
                        engine = self._engine(rule)
                        mode = desired_modes.get(p, "frozen")
                        engine.apply(p, mode, bool(rule.get("allow_delete_in_window", True)))
                        rec["sddl"] = get_sddl(p)
                        rec["mtime"] = st.st_mtime
                        rec["size"] = st.st_size
                except OSError:
                    pass
            else:
                self.logger.warning("[%s] 注意：原有文件不见了：%s", rule["name"], p)
                self._desktop_alert(f"{rule['name']}\n检测到文件被删除：\n{p}")
                self._restore_from_mirror(p, mirror, rule)
                del state.baseline[p]

    def _restore_from_mirror(self, path: str, mirror: str, rule: Dict[str, Any]) -> None:
        if not mirror or not os.path.isdir(mirror):
            return
        try:
            root = os.path.abspath(rule["path"])
            rel = os.path.relpath(path, root)
            if rel.startswith(".."):
                return
            src = os.path.join(mirror, rel)
            if os.path.isfile(src):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                shutil.copy2(src, path)
                self.logger.info("[%s] 已从镜像还原：%s", rule["name"], path)
        except Exception as exc:
            self.logger.error("镜像还原失败 %s：%s", path, exc)

    def _desktop_alert(self, message: str) -> None:
        if not self.cfg.guard.get("desktop_alert", True) or sys.platform != "win32":
            return
        def _show():
            try:
                ctypes.windll.shell32.MessageBoxTimeoutW(
                    0, message, APP_NAME, 0x30, 0, 6000
                )
            except Exception:
                pass
        threading.Thread(target=_show, daemon=True).start()

    def tick(self) -> None:
        """执行一轮配置重载与全部保护项巡检。"""
        self.cfg.reload_if_changed()
        active_ids = set()
        for rule in self.cfg.rules:
            active_ids.add(rule["id"])
            state = self._state(rule["id"])
            if not rule.get("enabled", True):
                if state.protected:
                    self.unprotect_rule(rule)
                continue
            if not state.protected:
                self.protect_rule(rule)
                continue
            try:
                self.apply_rule(rule)
            except Exception as exc:
                state.last_error = str(exc)
                self.logger.error("[%s] 巡检时出现异常：%s", rule["name"], exc)
        # 清理已被删除的配置项对应的状态，但不动磁盘权限
        for rid in list(self._states):
            if rid not in active_ids and self._states[rid].protected:
                self.logger.warning(
                    "配置里已经没有这个保护项了（%s），文件夹权限保持原样；如需恢复请手动取消保护", rid)
        # 巡检已冻结文件夹（发现权限被改动自动修复）
        try:
            self._verify_frozen()
        except Exception as exc:
            self.logger.error("冻结巡检异常：%s", exc)
        # 保护自身：config.json 与快照的受保护副本
        try:
            self._selfprotect_check()
        except Exception as exc:
            self.logger.error("自保护检查异常：%s", exc)

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        self._thread = threading.Thread(target=self._loop, name="LingGuard", daemon=True)
        self._thread.start()
        self.logger.info("后台守护已开始运行（每 %s 秒自动检查一次）",
                         self.cfg.guard.get("check_interval_seconds", 20))

    def stop(self) -> None:
        self.running = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        for handler in self.logger.handlers:
            if isinstance(handler, logging.FileHandler):
                handler.close()
        self.logger.info("后台守护已停止")

    def run_forever(self) -> None:
        """前台运行直到 Ctrl+C。"""
        self.start()
        try:
            while self.running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.logger.info("收到中断信号，退出")
        finally:
            self.stop()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:
                self.logger.error("巡检主循环异常：%s", exc)
            interval = max(1, int(self.cfg.guard.get("check_interval_seconds", 20)))
            self._stop_event.wait(interval)

    # ------------------------------------------------------------------ #
    # 状态输出
    # ------------------------------------------------------------------ #
    def status(self) -> List[Dict[str, Any]]:
        self.cfg.reload_if_changed()
        out = []
        now = datetime.now()
        for rule in self.cfg.rules:
            state = self._state(rule["id"])
            in_win, end_dt = in_any_window(rule.get("windows", []), now)
            nxt = next_window_start(rule.get("windows", []), now)
            if not rule.get("enabled", True):
                mode_text = "已取消保护"
            elif not state.protected:
                mode_text = "保护未生效"
            elif in_win:
                mode_text = "备份窗口（新文件可写，静置后固化）"
            else:
                mode_text = "窗口外（全只读锁定）"
            out.append({
                "id": rule["id"],
                "name": rule["name"],
                "path": rule["path"],
                "enabled": bool(rule.get("enabled", True)),
                "protected": state.protected,
                "mode_text": mode_text,
                "in_window": in_win,
                "window_end": end_dt.strftime("%Y-%m-%d %H:%M:%S") if end_dt else "",
                "next_window": nxt.strftime("%Y-%m-%d %H:%M") if nxt else "无",
                "windows_desc": describe_windows(rule.get("windows", [])),
                "freeze_minutes": self._freeze_minutes(rule),
                "managed_items": len(state.baseline),
                "last_error": state.last_error,
            })
        return out

    # ------------------------------------------------------------------ #
    # 一键体检：红绿灯自检（环境 / NTFS / 路径 / 快照 / 权限 / 巡检时间）
    # ------------------------------------------------------------------ #
    def health_check(self) -> Dict[str, Any]:
        """逐项自检，返回 {"level": ok|warn|bad, "summary", "items": [{group, level, text, advice}]}。"""
        items: List[Dict[str, str]] = []

        def add(group: str, level: str, text: str, advice: str = "") -> None:
            items.append({"group": group, "level": level, "text": text, "advice": advice})

        # ---- 运行环境 ----
        ver = self.cfg.data.get("app", {}).get("version", "")
        add("运行环境", "ok", f"{APP_NAME} {ver}（{APP_NAME_EN_FULL}）")
        if is_admin():
            add("运行环境", "ok", "管理员权限已就绪，可以修改文件夹权限")
        else:
            add("运行环境", "bad", "当前不是管理员身份，加入保护、冻结、解冻都可能不生效",
                "关闭程序后，右键程序 →「以管理员身份运行」")
        add("运行环境", "ok", f"运行平台：{sys.platform}")
        if os.path.isfile(self.cfg.path):
            add("运行环境", "ok", "配置文件 config.json 读取正常")
        else:
            add("运行环境", "warn", "没有找到 config.json，正在使用默认配置",
                "确认程序目录是否完整，或重新保存一次配置")
        mode = self.cfg.unfreeze_mode()
        if mode == "off":
            add("运行环境", "ok", "解冻复核：未开启",
                "如担心误操作或内部人员私自解冻，可在右上角「解冻复核」中开启口令或双人复核")
        else:
            add("运行环境", "ok", f"解冻复核：{self.cfg.unfreeze_mode_text()}（已生效）")

        sp = self.selfprotect
        if sp.get("ready"):
            if sp.get("locked"):
                add("运行环境", "ok",
                    f"自保护：config.json 与快照的受保护副本共 {sp.get('files', 0)} 个文件，已只读锁定")
            elif is_admin():
                add("运行环境", "warn", "自保护：受保护副本已建立，但只读锁定没有生效",
                    "重新以管理员身份运行，或点「立即巡检」让程序重新锁定")
            else:
                add("运行环境", "ok", f"自保护：受保护副本 {sp.get('files', 0)} 个文件（锁定需管理员身份）")
            if sp.get("restored"):
                add("运行环境", "warn",
                    f"自保护曾自动恢复被删改的快照/配置 {sp['restored']} 次（最近：{sp.get('last_event') or '—'}）",
                    "若不是本人操作，请检查是否有人或程序动过 state 目录")
        else:
            add("运行环境", "warn", "自保护副本还没有建立",
                "点「立即巡检」后重新体检")

        # ---- 定时保护任务 ----
        st_rows = {s["id"]: s for s in self.status()}
        for rule in self.cfg.rules:
            name = str(rule.get("name") or rule.get("id"))
            path = os.path.abspath(rule.get("path", ""))
            s = st_rows.get(rule["id"], {})
            st = self._state(rule["id"])
            reason = ntfs_unsupported_reason(path)
            if reason:
                add(name, "bad", "文件夹位置不能用：" + reason.splitlines()[0], "请改选本机 NTFS 磁盘上的文件夹")
            elif not os.path.isdir(path):
                add(name, "bad", f"文件夹不存在：{path}", "确认磁盘是否接好、路径是否被移动；可编辑任务修改路径")
            else:
                add(name, "ok", f"文件夹存在，位于 NTFS 磁盘：{path}")
            if not rule.get("enabled", True):
                add(name, "warn", "任务已停用，现在不会自动保护", "选中该任务，点「加入保护」启用")
            elif not st.protected:
                add(name, "bad", "任务已启用，但保护没有生效", "选中该任务，点「加入保护」")
            else:
                add(name, "ok", "保护已生效：" + str(s.get("mode_text", "")))
            sf = self._state_file(rule["id"])
            snap = self._load_json(sf) if os.path.isfile(sf) else {}
            n = len(snap.get("items", []))
            if st.protected and n == 0:
                add(name, "bad", "缺少原始权限快照（取消保护后将无法还原）",
                    "先点「取消保护」，再点「加入保护」重新保存快照")
            elif n:
                add(name, "ok", f"原始权限快照完整（共 {n} 项）")
            elif not st.protected:
                add(name, "ok", "尚未加入保护，暂无快照（正常）")
            if st.protected and st.baseline:
                bad_cnt = missing = checked = 0
                for p, rec in st.baseline.items():
                    if not os.path.exists(p):
                        missing += 1
                        continue
                    try:
                        if get_sddl(p) != rec.get("sddl"):
                            bad_cnt += 1
                    except Exception:
                        bad_cnt += 1
                    checked += 1
                if bad_cnt or missing:
                    add(name, "warn",
                        f"权限核对：{checked} 项中有 {bad_cnt} 项被改动、{missing} 项不见（下次巡检会自动修复）",
                        "点「立即巡检」马上修复；反复出现请排查是否有程序在改权限")
                else:
                    add(name, "ok", f"权限核对：{checked} 项均与预期一致")
            if st.last_check:
                add(name, "ok", "最近巡检时间：" +
                    datetime.fromtimestamp(st.last_check).strftime("%Y-%m-%d %H:%M:%S"))
            if st.last_error:
                add(name, "warn", "最近一次错误：" + st.last_error,
                    "对照提示处理；不清楚可点「复制诊断信息」发给技术支持")

        # ---- 一键冻结 ----
        f_rows = {s["id"]: s for s in self.frozen_status()}
        for entry in self.cfg.frozen_folders:
            name = str(entry.get("name") or entry.get("id"))
            path = os.path.abspath(entry.get("path", ""))
            fr = f_rows.get(entry["id"], {})
            reason = ntfs_unsupported_reason(path)
            if reason:
                add(name, "bad", "文件夹位置不能用：" + reason.splitlines()[0], "请改选本机 NTFS 磁盘上的文件夹")
            elif not os.path.isdir(path):
                add(name, "bad", f"文件夹不存在：{path}", "确认磁盘是否接好、路径是否被移动")
            else:
                add(name, "ok", f"文件夹存在，位于 NTFS 磁盘：{path}")
            sf = self._frozen_state_file(entry["id"])
            if not os.path.isfile(sf):
                add(name, "ok", "当前未冻结（正常读写）；需要锁定请点「一键冻结」")
                continue
            data = self._load_json(sf)
            expected = data.get("frozen_sddl") or {}
            add(name, "ok", f"已冻结（{fr.get('frozen_at') or '时间未知'}），共 {fr.get('managed_items', len(expected))} 项")
            if not expected:
                add(name, "bad", "冻结记录里没有权限校验数据", "建议点「解冻」后重新冻结")
            else:
                bad_cnt = missing = checked = 0
                for p, sddl in expected.items():
                    if not os.path.exists(p):
                        missing += 1
                        continue
                    try:
                        if get_sddl(p) != sddl:
                            bad_cnt += 1
                    except Exception:
                        bad_cnt += 1
                    checked += 1
                if bad_cnt or missing:
                    add(name, "warn",
                        f"冻结核对：{checked} 项中有 {bad_cnt} 项权限被改动、{missing} 项不见（下次巡检会自动修复）",
                        "点「立即巡检」马上修复；反复出现请检查是否有人尝试解锁")
                else:
                    add(name, "ok", f"冻结核对：{checked} 项均为只读、禁删的冻结状态")
            if self._frozen_last_verify:
                add(name, "ok", "最近巡检时间：" +
                    datetime.fromtimestamp(self._frozen_last_verify).strftime("%Y-%m-%d %H:%M:%S"))

        if not self.cfg.rules and not self.cfg.frozen_folders:
            add("总体", "warn", "还没有配置任何要保护的文件夹", "点「添加任务」或「添加冻结文件夹」开始使用")

        bad = sum(1 for i in items if i["level"] == "bad")
        warn = sum(1 for i in items if i["level"] == "warn")
        level = "bad" if bad else ("warn" if warn else "ok")
        if level == "ok":
            summary = f"全部正常：共检查 {len(items)} 项，没有发现问题"
        elif level == "warn":
            summary = f"基本正常：有 {warn} 项需要注意" + (f"，{bad} 项异常" if bad else "")
        else:
            summary = f"发现异常：{bad} 项异常" + (f"，{warn} 项需要注意" if warn else "")
        return {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "level": level, "summary": summary, "items": items,
            "ok": len(items) - bad - warn, "warn": warn, "bad": bad,
        }


# ---------------------------------------------------------------------- #
# 开机自启（Windows 计划任务）
# ---------------------------------------------------------------------- #
def install_service() -> Tuple[bool, str]:
    """注册登录时自动以最高权限启动守护进程。"""
    if not is_admin():
        return False, "请先以管理员身份运行"
    if getattr(sys, "frozen", False):
        cmd = f'"{sys.executable}" start'
    else:
        script = os.path.join(BASE_DIR, "main.py")
        cmd = f'"{sys.executable}" "{script}" start'
    args = ["schtasks", "/Create", "/TN", TASK_NAME, "/TR", cmd,
            "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"]
    res = subprocess.run(args, capture_output=True, text=True, encoding="gbk", errors="replace")
    if res.returncode == 0:
        for old in LEGACY_TASK_NAMES:
            subprocess.run(["schtasks", "/Delete", "/TN", old, "/F"],
                           capture_output=True, text=True, encoding="gbk", errors="replace")
    return res.returncode == 0, (res.stdout + res.stderr).strip()


def uninstall_service() -> Tuple[bool, str]:
    args = ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"]
    res = subprocess.run(args, capture_output=True, text=True, encoding="gbk", errors="replace")
    return res.returncode == 0, (res.stdout + res.stderr).strip()
