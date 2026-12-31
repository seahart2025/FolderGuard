# -*- coding: utf-8 -*-
"""凌动文件夹守护神（LingGuard Folder Sentinel）- 图形界面（需要带 tkinter 的 Python）。

界面结构：
  顶部品牌栏（盾牌图标 + 中文名 + LingGuard 英文名 + 权限状态 + 全局工具：一键体检 / 保护报告 / 复制诊断 / 解冻复核）
  三个标签页：
    ① 定时保护 · 备份窗口：按多个时间段控制 NTFS 权限，窗口内限时写入、静置固化
       （加入保护 / 取消保护 / 立即固化 / 立即巡检 / 立即刷新，对应命令行 protect / unprotect /
        freeze --immediate / once / status；支持多选与 Ctrl+A 全选）
    ② 一键冻结 · 永久只读：无时间限制，冻结后只读、禁删、可复制，随时解冻还原
       （一键冻结 / 解冻 = 命令行 freeze-folder / unfreeze-folder；解冻受「解冻复核」保护）
    ③ 使用说明：内置完整使用说明（读取 使用说明.txt，随程序一起显示，无需另开文件）
  运行日志 + 底栏（技术支持 / 定制 / 功能链）

注意：本工具只支持 Windows 系统、只对「本机 NTFS 磁盘」上的文件夹生效。
"""
from __future__ import annotations

import ctypes
import os
import queue
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

from config import (APP_NAME, APP_NAME_EN, APP_NAME_EN_FULL, APP_VERSION,
                    CUSTOMIZE_NOTE, OFFICIAL_SITE, SUPPORT_PHONE, ConfigManager,
                    validate_window)
from guard import GuardEngine, install_service
from ntfs_acl import is_admin, ntfs_unsupported_reason
import report as report_mod
from schedule import describe_windows

BG = "#F5F7FA"
CARD = "#FFFFFF"
BLUE = "#2563EB"
BLUE_LIGHT = "#EFF6FF"
TEXT = "#1F2937"
MUTED = "#6B7280"
BORDER = "#E5E7EB"
GREEN = "#16A34A"
GREEN_LIGHT = "#DCFCE7"
GREEN_DARK = "#15803D"
RED = "#DC2626"

# 星期下拉框中文选项 -> 配置内部英文标识
DAY_LABELS = [
    ("每天", "ALL"),
    ("工作日（周一～周五）", "WEEKDAYS"),
    ("周末（周六～周日）", "WEEKENDS"),
    ("周一～周五", "Mon,Tue,Wed,Thu,Fri"),
    ("周六、周日", "Sat,Sun"),
    ("周一、周三、周五", "Mon,Wed,Fri"),
    ("周二、周四", "Tue,Thu"),
    ("周一", "Mon"),
    ("周二", "Tue"),
    ("周三", "Wed"),
    ("周四", "Thu"),
    ("周五", "Fri"),
    ("周六", "Sat"),
    ("周日", "Sun"),
]
DAY_CODE_TO_LABEL = {code: label for label, code in DAY_LABELS}
DAY_LABEL_TO_CODE = {label: code for label, code in DAY_LABELS}
DAY_CN_TO_EN = {"周一": "Mon", "周二": "Tue", "周三": "Wed", "周四": "Thu",
                "周五": "Fri", "周六": "Sat", "周日": "Sun"}

# 使用说明.txt 缺失时的兜底摘要（正常情况读取同目录/打包内的 使用说明.txt）
FALLBACK_HELP = f"""{APP_NAME} · {APP_VERSION}（{APP_NAME_EN_FULL}）
支持个性化定制 · 企业团体定制
技术支持电话：{SUPPORT_PHONE}（手机微信同号）  官方网站：{OFFICIAL_SITE}

【适用范围（重要）】
本工具仅支持 Windows 系统 + 本机 NTFS 磁盘上的文件夹。
不支持 FAT32 / exFAT / ReFS、网络共享与映射盘、云盘同步目录。

【功能概览】
· 定时保护（备份窗口）：窗口外全只读，窗口内限时允许备份写入，静置自动固化
· 一键冻结（永久只读）：只读、禁删、可复制，没有时间限制，随时解冻还原

详细说明请查看程序同目录的「使用说明.txt」。
"""


def resource_path(name: str) -> str:
    """定位打包内嵌资源（图标等）。"""
    if getattr(sys, "frozen", False):
        base = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, name)


def set_window_icon(window: tk.Misc) -> None:
    """为窗口设置盾牌图标（失败时静默忽略）。"""
    ico = resource_path("app.ico")
    if os.path.isfile(ico):
        try:
            window.iconbitmap(ico)
        except tk.TclError:
            pass


class ToolTip:
    """按钮悬停说明，帮助用户理解每个按钮的作用。"""

    def __init__(self, widget: tk.Misc, text: str):
        self.widget = widget
        self.text = text
        self.tip: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self._show, add="+")
        widget.bind("<Leave>", self._hide, add="+")

    def _show(self, _event=None) -> None:
        if self.tip is not None:
            return
        x = self.widget.winfo_rootx() + 10
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        tip = tk.Toplevel(self.widget)
        tip.wm_overrideredirect(True)
        tip.wm_geometry(f"+{x}+{y}")
        tk.Label(tip, text=self.text, bg="#FFFBEB", fg="#92400E",
                 font=("微软雅黑", 9), relief="solid", bd=1,
                 highlightbackground="#FCD34D", padx=8, pady=5,
                 justify="left", wraplength=320).pack()
        self.tip = tip

    def _hide(self, _event=None) -> None:
        if self.tip is not None:
            self.tip.destroy()
            self.tip = None


def ensure_admin_gui() -> bool:
    if is_admin() or sys.platform != "win32":
        return True
    res = messagebox.askyesno(
        APP_NAME,
        "修改 NTFS 权限需要管理员权限。\n\n"
        "是否现在以管理员身份重新启动本工具？\n"
        "（选择“否”仍可查看配置，但无法加入保护、冻结或解冻）",
    )
    if res:
        if getattr(sys, "frozen", False):
            args = ""
        else:
            args = " ".join(f'"{a}"' for a in [sys.executable, os.path.join(os.path.dirname(__file__), "main.py"), "gui"])
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, None, 1)
        return False
    return True


class RuleDialog(tk.Toplevel):
    """新增/编辑定时保护项（含多个时间段配置）。"""

    def __init__(self, parent: tk.Tk, rule: Optional[Dict[str, Any]] = None):
        super().__init__(parent)
        self.title("编辑保护项" if rule else "添加保护项")
        self.geometry("820x860")
        self.minsize(780, 760)
        self.resizable(True, True)
        self.transient(parent)
        self.grab_set()
        set_window_icon(self)
        self.result: Optional[Dict[str, Any]] = None
        self.windows: List[Dict[str, Any]] = []

        frm = ttk.Frame(self, padding=(18, 14))
        frm.pack(fill="both", expand=True)
        frm.columnconfigure(1, weight=1)

        def hint(r: int, text: str) -> None:
            ttk.Label(frm, text=text, foreground=MUTED,
                      font=("微软雅黑", 8), wraplength=720,
                      justify="left").grid(row=r, column=1, columnspan=2, sticky="w", pady=(0, 6))

        self.var_name = tk.StringVar(value=rule.get("name", "") if rule else "")
        self.var_path = tk.StringVar(value=rule.get("path", "") if rule else "")
        self.var_account = tk.StringVar(value=rule.get("backup_account", "") if rule else "")
        self.var_freeze = tk.StringVar(value=str(rule.get("freeze_after_minutes") or "") if rule else "10")
        self.var_recursive = tk.BooleanVar(value=bool(rule.get("recursive", True) if rule else True))
        self.var_delete = tk.BooleanVar(value=bool(rule.get("allow_delete_in_window", True) if rule else True))
        self.var_lock = tk.BooleanVar(value=bool(rule.get("lock_outside_window", True) if rule else True))
        self.var_enabled = tk.BooleanVar(value=bool(rule.get("enabled", True) if rule else True))

        row = 0
        ttk.Label(frm, text="名称：").grid(row=row, column=0, sticky="nw", pady=5)
        ttk.Entry(frm, textvariable=self.var_name).grid(row=row, column=1, sticky="ew", pady=5)
        row += 1
        hint(row, "仅用于列表识别，不影响实际保护；建议填写业务名称，如「备份目录定时保护」。")
        row += 1

        ttk.Label(frm, text="保护文件夹：").grid(row=row, column=0, sticky="nw", pady=5)
        path_box = ttk.Frame(frm)
        path_box.grid(row=row, column=1, sticky="ew", pady=5)
        path_box.columnconfigure(0, weight=1)
        ttk.Entry(path_box, textvariable=self.var_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(path_box, text="浏览…", width=8, command=self._browse).grid(row=0, column=1, padx=(6, 0))
        row += 1
        hint(row, "要防勒索的备份目录绝对路径（可用「浏览…」选择）。加入保护时自动保存原始 NTFS 权限，取消保护时完整还原。"
                  "仅支持 Windows 本机 NTFS 磁盘上的文件夹（FAT32/exFAT、网络共享与映射盘不支持）。")
        row += 1

        ttk.Label(frm, text="备份程序账户：").grid(row=row, column=0, sticky="nw", pady=5)
        ttk.Entry(frm, textvariable=self.var_account).grid(row=row, column=1, sticky="ew", pady=5)
        row += 1
        hint(row, "填写实际运行备份程序/服务的 Windows 账户（如 EXCELYUN\\seahart 或 SID），该账户受写入策略限制；"
                  "留空 = 当前登录账户。管理员与 SYSTEM 始终保留完全控制，用于维护和取消保护。")
        row += 1

        ttk.Label(frm, text="固化延迟（分钟）：").grid(row=row, column=0, sticky="nw", pady=5)
        ttk.Entry(frm, textvariable=self.var_freeze, width=10).grid(row=row, column=1, sticky="w", pady=5)
        row += 1
        hint(row, "窗口内文件最后写入超过 N 分钟后自动「固化」：禁止改写、改属性、改权限，但保留删除权限供清理旧备份。"
                  "建议 ≥10 分钟，且大于最大单文件写入耗时，避免大文件写一半被锁定。")
        row += 1

        opts = ttk.Frame(frm)
        opts.grid(row=row, column=0, columnspan=3, sticky="w", pady=5)
        ttk.Checkbutton(opts, text="递归子文件夹", variable=self.var_recursive).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(opts, text="窗口内允许删除旧备份", variable=self.var_delete).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(opts, text="窗口外全只读锁定", variable=self.var_lock).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(opts, text="启用保护", variable=self.var_enabled).pack(side="left")
        row += 1
        hint(row,
             "· 递归子文件夹：同时保护所有下级目录与文件；不勾选则只保护根目录。\n"
             "· 窗口内允许删除旧备份：已固化文件保留 DELETE 权限，备份程序可清理过期备份（但不能改内容）。\n"
             "· 窗口外全只读锁定：非备份时段禁止新建、改写、删除，勒索病毒无法加密落盘。\n"
             "· 启用保护：保存后立即加入保护；不勾选则仅保存配置，可稍后在列表选中再点「加入保护」。")
        row += 1

        ttk.Separator(frm, orient="horizontal").grid(row=row, column=0, columnspan=3, sticky="ew", pady=10)
        row += 1
        ttk.Label(frm, text="允许备份的时间段（可配置多个，支持跨午夜）：",
                  font=("微软雅黑", 10, "bold")).grid(row=row, column=0, columnspan=3, sticky="w")
        row += 1
        hint(row, "只有在下列时间段内，备份程序才允许写入新文件；其余时间文件夹完全只读。"
                  "添加多个窗口可适配不同日期的备份计划。")
        row += 1

        win_frame = ttk.Frame(frm)
        win_frame.grid(row=row, column=0, columnspan=3, sticky="ew")
        win_frame.columnconfigure(0, weight=1)
        self.win_list = tk.Listbox(win_frame, height=5, selectmode="single")
        self.win_list.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        btns = ttk.Frame(win_frame)
        btns.grid(row=0, column=1, padx=(8, 0))
        ttk.Button(btns, text="删除所选", command=self._del_window, width=12).pack(pady=2)
        row += 1

        wf = ttk.Frame(frm)
        wf.grid(row=row, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        ttk.Label(wf, text="星期：").pack(side="left")
        first_days = ",".join((rule or {}).get("windows", [{}])[0].get("days", ["ALL"]))
        self.var_days = tk.StringVar(value=DAY_CODE_TO_LABEL.get(first_days, "每天"))
        ttk.Combobox(wf, textvariable=self.var_days, width=20, state="readonly",
                     values=[label for label, _ in DAY_LABELS]).pack(side="left", padx=(0, 10))
        ttk.Label(wf, text="开始：").pack(side="left")
        self.var_start = tk.StringVar(value="02:00")
        ttk.Entry(wf, textvariable=self.var_start, width=7).pack(side="left", padx=(0, 10))
        ttk.Label(wf, text="结束：").pack(side="left")
        self.var_end = tk.StringVar(value="03:30")
        ttk.Entry(wf, textvariable=self.var_end, width=7).pack(side="left", padx=(0, 10))
        ttk.Button(wf, text="添加时间段", command=self._add_window).pack(side="left")
        row += 1
        hint(row, "选好星期与起止时间后点「添加时间段」加入列表；结束时间早于开始时间即表示跨午夜"
                  "（例如 23:00-01:00 表示当天 23:00 到次日 01:00）。选中列表中的时间段可点「删除所选」。")
        row += 1

        for w in (rule or {}).get("windows", []):
            self.windows.append(dict(w))
        self._refresh_windows()

        foot = ttk.Frame(frm)
        foot.grid(row=row, column=0, columnspan=3, sticky="e", pady=(10, 0))
        ttk.Button(foot, text="取消", command=self.destroy, width=10).pack(side="right", padx=(8, 0))
        ttk.Button(foot, text="确定", command=self._ok, width=10).pack(side="right")

    def _browse(self) -> None:
        d = filedialog.askdirectory(title="选择要保护的文件夹")
        if d:
            self.var_path.set(os.path.normpath(d))
            if not self.var_name.get().strip():
                self.var_name.set(os.path.basename(d) or d)

    def _refresh_windows(self) -> None:
        self.win_list.delete(0, "end")
        for w in self.windows:
            self.win_list.insert("end", f"{describe_windows([w])}   ({w['start']}-{w['end']})")

    def _add_window(self) -> None:
        raw = self.var_days.get().strip()
        code = DAY_LABEL_TO_CODE.get(raw, raw)
        days = [DAY_CN_TO_EN.get(x.strip(), x.strip()) for x in code.split(",") if x.strip()]
        win = {"days": days or ["ALL"],
               "start": self.var_start.get().strip(), "end": self.var_end.get().strip()}
        try:
            validate_window(win)
        except ValueError as exc:
            messagebox.showerror("时间段无效", str(exc), parent=self)
            return
        self.windows.append(win)
        self._refresh_windows()

    def _del_window(self) -> None:
        idx = self.win_list.curselection()
        if idx:
            del self.windows[idx[0]]
            self._refresh_windows()

    def _ok(self) -> None:
        path = self.var_path.get().strip()
        if not path or not os.path.isabs(path):
            messagebox.showerror("路径无效", "请输入要保护的绝对文件夹路径。", parent=self)
            return
        reason = ntfs_unsupported_reason(path)
        if reason:
            messagebox.showerror("不支持该文件夹", reason, parent=self)
            return
        freeze = self.var_freeze.get().strip()
        try:
            freeze_val = float(freeze) if freeze else None
            if freeze_val is not None and freeze_val < 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("参数无效", "固化延迟必须是非负数字（分钟）。", parent=self)
            return
        self.result = {
            "name": self.var_name.get().strip() or os.path.basename(path),
            "path": os.path.normpath(path),
            "backup_account": self.var_account.get().strip(),
            "freeze_after_minutes": freeze_val,
            "recursive": bool(self.var_recursive.get()),
            "allow_delete_in_window": bool(self.var_delete.get()),
            "lock_outside_window": bool(self.var_lock.get()),
            "enabled": bool(self.var_enabled.get()),
            "windows": list(self.windows),
        }
        self.destroy()


class FrozenDialog(tk.Toplevel):
    """添加/编辑一键冻结文件夹。"""

    def __init__(self, parent: tk.Tk, entry: Optional[Dict[str, Any]] = None):
        super().__init__(parent)
        self.title("编辑冻结文件夹" if entry else "添加冻结文件夹")
        self.geometry("760x540")
        self.minsize(720, 500)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        set_window_icon(self)
        self.result: Optional[Dict[str, Any]] = None

        frm = ttk.Frame(self, padding=(20, 16))
        frm.pack(fill="both", expand=True)
        frm.columnconfigure(1, weight=1)

        self.var_name = tk.StringVar(value=entry.get("name", "") if entry else "")
        self.var_path = tk.StringVar(value=entry.get("path", "") if entry else "")

        row = 0
        ttk.Label(frm, text="名称：").grid(row=row, column=0, sticky="nw", pady=6)
        ttk.Entry(frm, textvariable=self.var_name).grid(row=row, column=1, sticky="ew", pady=6)
        row += 1
        ttk.Label(frm, text="仅用于列表识别，可留空（自动取文件夹名）。", foreground=MUTED,
                  font=("微软雅黑", 8)).grid(row=row, column=1, sticky="w", pady=(0, 6))
        row += 1

        ttk.Label(frm, text="文件夹路径：").grid(row=row, column=0, sticky="nw", pady=6)
        path_box = ttk.Frame(frm)
        path_box.grid(row=row, column=1, sticky="ew", pady=6)
        path_box.columnconfigure(0, weight=1)
        ttk.Entry(path_box, textvariable=self.var_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(path_box, text="浏览…", width=8, command=self._browse).grid(row=0, column=1, padx=(6, 0))
        row += 1
        ttk.Label(frm, text="要锁定为只读的文件夹绝对路径（可用「浏览…」选择）。"
                            "冻结时会自动保存原始 NTFS 权限快照，解冻时按快照完整还原。"
                            "仅支持 Windows 本机 NTFS 磁盘上的文件夹（FAT32/exFAT、网络共享与映射盘不支持）。",
                  foreground=MUTED, font=("微软雅黑", 8), wraplength=660,
                  justify="left").grid(row=row, column=1, sticky="w", pady=(0, 6))
        row += 1

        ttk.Separator(frm, orient="horizontal").grid(row=row, column=0, columnspan=2, sticky="ew", pady=12)
        row += 1

        card = tk.Frame(frm, bg="#F0F9FF", highlightbackground="#BAE6FD", highlightthickness=1)
        card.grid(row=row, column=0, columnspan=2, sticky="ew")
        tk.Label(card, text="冻结效果（没有时间限制，重启电脑依然有效）", bg="#F0F9FF", fg="#075985",
                 font=("微软雅黑", 10, "bold")).pack(anchor="w", padx=14, pady=(10, 4))
        effects = (
            "✓ 允许：读取文件、打开查看、复制文件与整个文件夹\n"
            "✗ 禁止：新建、改写、追加、重命名、删除（含文件夹自身与所有子项）\n"
            "✗ 禁止：修改属性、修改权限、取得所有权\n"
            "↺ 解冻：在本页选中该文件夹点「解冻」，按快照完整还原原始权限，恢复正常读写\n"
            "范围：冻结整个文件夹及全部子文件夹、文件（不受时间段限制，也不会自动解除）\n"
            "提示：同一文件夹不能同时用于「定时保护」与「一键冻结」，如需切换请先取消另一种模式"
        )
        tk.Label(card, text=effects, bg="#F0F9FF", fg=TEXT, font=("微软雅黑", 9),
                 justify="left", anchor="w").pack(anchor="w", padx=14, pady=(0, 12))
        row += 1

        foot = ttk.Frame(frm)
        foot.grid(row=row, column=0, columnspan=2, sticky="e", pady=(18, 0))
        ttk.Button(foot, text="取消", command=self.destroy, width=10).pack(side="right", padx=(8, 0))
        ttk.Button(foot, text="确定", command=self._ok, width=10).pack(side="right")

    def _browse(self) -> None:
        d = filedialog.askdirectory(title="选择要冻结的文件夹")
        if d:
            self.var_path.set(os.path.normpath(d))
            if not self.var_name.get().strip():
                self.var_name.set(os.path.basename(d) or d)

    def _ok(self) -> None:
        path = self.var_path.get().strip()
        if not path or not os.path.isabs(path):
            messagebox.showerror("路径无效", "请输入要冻结的绝对文件夹路径。", parent=self)
            return
        if not os.path.isdir(path):
            messagebox.showerror("文件夹不存在", f"找不到文件夹：\n{path}", parent=self)
            return
        reason = ntfs_unsupported_reason(path)
        if reason:
            messagebox.showerror("不支持该文件夹", reason, parent=self)
            return
        self.result = {
            "name": self.var_name.get().strip() or os.path.basename(path) or path,
            "path": os.path.normpath(path),
        }
        self.destroy()


class UnfreezePolicyDialog(tk.Toplevel):
    """解冻复核设置（企业定制版）：关闭 / 管理员口令 / 双人复核。"""

    def __init__(self, parent: tk.Tk, cfg: ConfigManager):
        super().__init__(parent)
        self.cfg = cfg
        self.saved = False
        self.title("解冻复核设置 · 企业定制版")
        self.geometry("720x620")
        self.minsize(680, 580)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        set_window_icon(self)

        frm = ttk.Frame(self, padding=(22, 16))
        frm.pack(fill="both", expand=True)
        frm.columnconfigure(0, weight=1)

        cur_mode = cfg.unfreeze_mode()
        tk.Label(frm, text="解冻复核（企业定制版亮点）", bg=BG, fg=TEXT,
                 font=("微软雅黑", 12, "bold")).pack(anchor="w")
        tk.Label(frm,
                 text="开启后，解冻文件夹前必须先验证口令，防止误操作或内部人员私自解冻。\n"
                      "口令只保存加盐摘要（不可反推），忘记口令需由管理员手工重置 config.json 中的 unfreeze_policy。",
                 bg=BG, fg=MUTED, font=("微软雅黑", 9), justify="left",
                 wraplength=660).pack(anchor="w", pady=(4, 10))

        cur_txt = cfg.unfreeze_mode_text()
        self.cur_label = tk.Label(frm, text=f"当前状态：{cur_txt}", bg="#EFF6FF", fg="#1E40AF",
                                  font=("微软雅黑", 9, "bold"), anchor="w", padx=10, pady=6)
        self.cur_label.pack(fill="x")

        self.var_mode = tk.StringVar(value=cur_mode)
        box = tk.Frame(frm, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="x", pady=(10, 6))
        opts = [
            ("off", "不开启（默认）", "解冻前只需确认一次，不要口令（适合个人电脑）"),
            ("password", "口令复核", "解冻前输入管理员口令；答错直接取消解冻"),
            ("dual", "双人复核", "解冻前依次输入「管理员口令」和「复核人口令」，两套口令分别由两人保管"),
        ]
        for val, title, desc in opts:
            rowf = tk.Frame(box, bg=CARD)
            rowf.pack(fill="x", padx=12, pady=(8, 0))
            ttk.Radiobutton(rowf, text=title, value=val, variable=self.var_mode,
                            command=self._toggle).pack(anchor="w")
            tk.Label(rowf, text=desc, bg=CARD, fg=MUTED, font=("微软雅黑", 8)).pack(anchor="w", padx=(22, 0))
        tk.Frame(box, bg=CARD, height=8).pack()

        form = ttk.Frame(frm)
        form.pack(fill="x", pady=(8, 0))
        form.columnconfigure(1, weight=1)

        row = 0
        self.var_cur = tk.StringVar()
        self.lbl_cur = ttk.Label(form, text="当前管理员口令：")
        self.ent_cur = ttk.Entry(form, textvariable=self.var_cur, show="*", width=26)
        self.lbl_cur.grid(row=row, column=0, sticky="w", pady=5)
        self.ent_cur.grid(row=row, column=1, sticky="w", pady=5)
        ttk.Label(form, text="修改或关闭已开启的复核时，需要先验证当前管理员口令",
                  foreground=MUTED, font=("微软雅黑", 8)).grid(row=row, column=2, sticky="w", padx=(8, 0))
        row += 1
        self._cur_widgets = (self.lbl_cur, self.ent_cur)

        self.var_pwd = tk.StringVar()
        self.var_pwd2 = tk.StringVar()
        self.lbl_pwd = ttk.Label(form, text="新管理员口令：")
        self.ent_pwd = ttk.Entry(form, textvariable=self.var_pwd, show="*", width=26)
        self.lbl_pwd.grid(row=row, column=0, sticky="w", pady=5)
        self.ent_pwd.grid(row=row, column=1, sticky="w", pady=5)
        ttk.Label(form, text="至少 4 位，由管理员本人保管", foreground=MUTED,
                  font=("微软雅黑", 8)).grid(row=row, column=2, sticky="w", padx=(8, 0))
        row += 1
        self.lbl_pwd2 = ttk.Label(form, text="确认管理员口令：")
        self.ent_pwd2 = ttk.Entry(form, textvariable=self.var_pwd2, show="*", width=26)
        self.lbl_pwd2.grid(row=row, column=0, sticky="w", pady=5)
        self.ent_pwd2.grid(row=row, column=1, sticky="w", pady=5)
        row += 1
        self._admin_widgets = (self.lbl_pwd, self.ent_pwd, self.lbl_pwd2, self.ent_pwd2)

        self.var_rv = tk.StringVar()
        self.var_rv2 = tk.StringVar()
        self.lbl_rv = ttk.Label(form, text="复核人口令：")
        self.ent_rv = ttk.Entry(form, textvariable=self.var_rv, show="*", width=26)
        self.lbl_rv2 = ttk.Label(form, text="确认复核人口令：")
        self.ent_rv2 = ttk.Entry(form, textvariable=self.var_rv2, show="*", width=26)
        self.lbl_rv.grid(row=row, column=0, sticky="w", pady=5)
        self.ent_rv.grid(row=row, column=1, sticky="w", pady=5)
        ttk.Label(form, text="由第二位复核人保管，不能与管理员口令相同", foreground=MUTED,
                  font=("微软雅黑", 8)).grid(row=row, column=2, sticky="w", padx=(8, 0))
        row += 1
        self.lbl_rv2.grid(row=row, column=0, sticky="w", pady=5)
        self.ent_rv2.grid(row=row, column=1, sticky="w", pady=5)
        row += 1
        self._dual_widgets = (self.lbl_rv, self.ent_rv, self.lbl_rv2, self.ent_rv2)

        self.tip = tk.Label(frm, text="", bg="#FEF3C7", fg="#92400E", font=("微软雅黑", 9),
                            justify="left", anchor="w", wraplength=660, padx=10, pady=7)
        self.tip.pack(fill="x", pady=(12, 0))

        foot = ttk.Frame(frm)
        foot.pack(fill="x", pady=(14, 0))
        ttk.Button(foot, text="取消", command=self.destroy, width=10).pack(side="right", padx=(8, 0))
        ttk.Button(foot, text="保存设置", command=self._save, width=12).pack(side="right")
        self._toggle()

    def _toggle(self) -> None:
        mode = self.var_mode.get()
        enabled = self.cfg.unfreeze_mode() != "off"
        # 当前口令只在已开启复核时需要
        for w in self._cur_widgets:
            w.grid() if enabled else w.grid_remove()
        for w in self._admin_widgets:
            w.grid() if mode != "off" else w.grid_remove()
        for w in self._dual_widgets:
            w.grid() if mode == "dual" else w.grid_remove()
        if mode == "off":
            self.tip.configure(text="关闭后：解冻只需在确认框中点「是」，不再校验口令。")
        elif mode == "password":
            self.tip.configure(text="口令复核：解冻时需输入管理员口令，口令错误立即取消解冻并记入日志。")
        else:
            self.tip.configure(text="双人复核：解冻时需管理员与复核人分别输入各自口令，两人都通过才执行解冻。")

    def _save(self) -> None:
        mode = self.var_mode.get()
        if self.cfg.unfreeze_mode() != "off":
            if not self.cfg.verify_policy_password(self.var_cur.get(), "admin"):
                messagebox.showerror("口令不正确", "当前管理员口令不正确，不能修改解冻复核设置。", parent=self)
                return
        try:
            if mode == "off":
                self.cfg.set_unfreeze_policy("off")
            else:
                a, a2 = self.var_pwd.get(), self.var_pwd2.get()
                if len(a) < 4:
                    raise ValueError("新管理员口令至少 4 位")
                if a != a2:
                    raise ValueError("两次输入的管理员口令不一致")
                r = r2 = ""
                if mode == "dual":
                    r, r2 = self.var_rv.get(), self.var_rv2.get()
                    if len(r) < 4:
                        raise ValueError("复核人口令至少 4 位")
                    if r != r2:
                        raise ValueError("两次输入的复核人口令不一致")
                    if r == a:
                        raise ValueError("复核人口令不能与管理员口令相同")
                self.cfg.set_unfreeze_policy(mode, a, r)
        except ValueError as exc:
            messagebox.showerror("无法保存", str(exc), parent=self)
            return
        self.saved = True
        self.destroy()


class UnfreezeAuthDialog(tk.Toplevel):
    """解冻前口令验证弹窗：按策略显示管理员口令 / 复核人口令输入框。"""

    def __init__(self, parent: tk.Tk, mode: str, target_name: str):
        super().__init__(parent)
        self.result: Optional[tuple] = None
        self.title("解冻复核")
        self.geometry("480x300" if mode == "dual" else "480x230")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        set_window_icon(self)

        frm = ttk.Frame(self, padding=(22, 16))
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text=f"解冻「{target_name}」前需要复核",
                  font=("微软雅黑", 11, "bold")).pack(anchor="w")
        ttk.Label(frm,
                  text=("已开启双人复核：请管理员与复核人分别输入各自口令。"
                        if mode == "dual" else "已开启口令复核：请输入管理员口令。"),
                  foreground=MUTED, font=("微软雅黑", 9)).pack(anchor="w", pady=(4, 12))

        self.var_admin = tk.StringVar()
        self.var_review = tk.StringVar()
        ttk.Label(frm, text="管理员口令：").pack(anchor="w")
        e1 = ttk.Entry(frm, textvariable=self.var_admin, show="*")
        e1.pack(fill="x", pady=(2, 10))
        e1.focus_set()
        self.ent_admin = e1
        if mode == "dual":
            ttk.Label(frm, text="复核人口令：").pack(anchor="w")
            self.ent_review = ttk.Entry(frm, textvariable=self.var_review, show="*")
            self.ent_review.pack(fill="x", pady=(2, 10))
        else:
            self.ent_review = None

        ttk.Label(frm, text="口令错误将取消解冻，并记入运行日志。",
                  foreground="#B45309", font=("微软雅黑", 8)).pack(anchor="w")
        foot = ttk.Frame(frm)
        foot.pack(fill="x", pady=(14, 0))
        ttk.Button(foot, text="取消", command=self.destroy, width=10).pack(side="right", padx=(8, 0))
        ttk.Button(foot, text="验证并解冻", command=self._ok, width=12).pack(side="right")

    def _ok(self) -> None:
        self.result = (self.var_admin.get(), self.var_review.get())
        self.destroy()


class HealthDialog(tk.Toplevel):
    """一键体检结果：红绿灯逐项展示。"""

    def __init__(self, parent: tk.Misc, result: Dict[str, Any]):
        super().__init__(parent)
        self.result = result
        self.title("一键体检 · 检查结果")
        self.geometry("820x640")
        self.minsize(760, 560)
        self.transient(parent)
        set_window_icon(self)

        colors = {"ok": (GREEN, "#F0FDF4", "#BBF7D0"),
                  "warn": ("#B45309", "#FFFBEB", "#FDE68A"),
                  "bad": (RED, "#FEF2F2", "#FCA5A5")}
        fg, bg, bd = colors.get(result.get("level", "ok"), colors["ok"])

        head = tk.Frame(self, bg=bg, highlightbackground=bd, highlightthickness=1)
        head.pack(fill="x", padx=16, pady=(14, 8))
        tk.Label(head, text=result.get("summary", ""), bg=bg, fg=fg,
                 font=("微软雅黑", 12, "bold"), anchor="w", padx=14).pack(side="left", pady=10)
        tk.Label(head, text=f"检查时间 {result.get('time', '')}", bg=bg, fg=MUTED,
                 font=("微软雅黑", 9)).pack(side="right", padx=14)

        body = tk.Frame(self, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        body.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        txt = tk.Text(body, bg=CARD, fg=TEXT, font=("微软雅黑", 10), relief="flat",
                      wrap="word", padx=14, pady=10, spacing1=1, spacing3=3, cursor="arrow")
        sb = ttk.Scrollbar(body, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        txt.tag_configure("group", font=("微软雅黑", 10, "bold"), foreground=BLUE,
                          spacing1=10, spacing3=2)
        txt.tag_configure("ok", foreground="#15803D", lmargin1=6, lmargin2=22)
        txt.tag_configure("warn", foreground="#B45309", lmargin1=6, lmargin2=22)
        txt.tag_configure("bad", foreground=RED, font=("微软雅黑", 10, "bold"), lmargin1=6, lmargin2=22)
        txt.tag_configure("advice", foreground=MUTED, font=("微软雅黑", 9),
                          lmargin1=34, lmargin2=42, spacing3=4)

        mark = {"ok": "● 正常", "warn": "▲ 注意", "bad": "✖ 异常"}
        last_group = None
        for it in result.get("items", []):
            if it["group"] != last_group:
                txt.insert("end", it["group"] + "\n", "group")
                last_group = it["group"]
            lvl = it.get("level", "ok")
            txt.insert("end", f"{mark.get(lvl, '·')}  {it.get('text', '')}\n", lvl)
            if it.get("advice") and lvl != "ok":
                txt.insert("end", f"建议：{it['advice']}\n", "advice")
        txt.configure(state="disabled")
        txt.bind("<MouseWheel>", lambda e: (txt.yview_scroll(int(-e.delta / 120), "units"), "break")[1])
        self.text = txt

        foot = tk.Frame(self, bg=BG)
        foot.pack(fill="x", padx=16, pady=(0, 12))
        tk.Label(foot, text=f"正常 {result.get('ok', 0)} 项 · 注意 {result.get('warn', 0)} 项 · 异常 {result.get('bad', 0)} 项",
                 bg=BG, fg=MUTED, font=("微软雅黑", 9)).pack(side="left")
        ttk.Button(foot, text="关闭", command=self.destroy, width=10).pack(side="right")
        ttk.Button(foot, text="复制体检结果", command=self._copy,
                   width=14).pack(side="right", padx=(0, 8))

    def _copy(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self.text.get("1.0", "end").strip())
        messagebox.showinfo("已复制", "体检结果已复制到剪贴板，可直接粘贴发送。", parent=self)


class MainWindow:
    def __init__(self, root: tk.Tk, cfg: ConfigManager, engine: GuardEngine):
        self.root = root
        self.cfg = cfg
        self.engine = engine
        self.log_queue: "queue.Queue[str]" = queue.Queue()
        self._alert_active = False
        self._frozen_alert_active = False
        engine.log_callback = self.log_queue.put
        if not engine.running:
            engine.start()
        root.title(f"{APP_NAME} {APP_NAME_EN} · {APP_VERSION}")
        root.geometry("1120x820")
        root.minsize(1000, 700)
        root.configure(bg=BG)
        set_window_icon(root)
        self._style()
        self._build_header()
        self._build_notebook()
        self._build_log()
        self._build_footer()
        self._poll_log()
        self._refresh_status()

    def _style(self) -> None:
        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure("TFrame", background=BG)
        st.configure("TLabel", background=BG, foreground=TEXT, font=("微软雅黑", 9))
        st.configure("TButton", font=("微软雅黑", 9), padding=(10, 6))
        st.configure("Treeview", font=("微软雅黑", 9), rowheight=30,
                     background=CARD, fieldbackground=CARD, foreground=TEXT)
        st.configure("Treeview.Heading", font=("微软雅黑", 9, "bold"),
                     background="#F8FAFC", foreground=TEXT)
        # 选中行用高对比度蓝底白字，避免浅色背景看不清选中状态
        st.map("Treeview",
               background=[("selected", BLUE), ("selected", "focus", BLUE)],
               foreground=[("selected", "#FFFFFF"), ("selected", "focus", "#FFFFFF")])
        st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 4, 0, 0))
        st.configure("TNotebook.Tab", font=("微软雅黑", 10, "bold"), padding=(22, 9),
                     background="#E2E8F0", foreground=MUTED)
        st.map("TNotebook.Tab",
               background=[("selected", CARD), ("active", "#DBEAFE")],
               foreground=[("selected", BLUE), ("active", BLUE)])

    # ------------------------------------------------------------------ #
    # 顶部品牌栏
    # ------------------------------------------------------------------ #
    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=CARD, height=92)
        header.pack(fill="x")
        header.pack_propagate(False)
        png = resource_path("app.png")
        if os.path.isfile(png):
            try:
                self.logo_img = tk.PhotoImage(file=png)
                logo = tk.Label(header, image=self.logo_img, bg=CARD, bd=0)
            except tk.TclError:
                logo = tk.Label(header, text="盾", bg=BLUE, fg="white",
                                font=("微软雅黑", 16, "bold"), width=3, height=2)
        else:
            logo = tk.Label(header, text="盾", bg=BLUE, fg="white",
                            font=("微软雅黑", 16, "bold"), width=3, height=2)
        logo.pack(side="left", padx=(20, 14), pady=14)
        txt = tk.Frame(header, bg=CARD)
        txt.pack(side="left")
        name_row = tk.Frame(txt, bg=CARD)
        name_row.pack(anchor="w")
        tk.Label(name_row, text=APP_NAME, bg=CARD, fg=TEXT,
                 font=("微软雅黑", 16, "bold")).pack(side="left")
        # 英文名标识（LingGuard）
        tk.Label(name_row, text=f" {APP_NAME_EN} ", bg=BLUE_LIGHT, fg=BLUE,
                 font=("微软雅黑", 9, "bold"), pady=1).pack(side="left", padx=(10, 0), pady=(5, 0))
        admin_txt = "管理员权限已就绪" if is_admin() else "未提权（无法修改 NTFS 权限）"
        tk.Label(txt, text=f"{APP_NAME_EN_FULL}  ·  {APP_VERSION}  ·  {admin_txt}", bg=CARD,
                 fg=GREEN if is_admin() else RED, font=("微软雅黑", 9)).pack(anchor="w")
        tk.Label(txt, text="仅支持 Windows 本机 NTFS 磁盘  ·  定时保护备份文件夹  ·  一键冻结/解冻资料夹", bg=CARD,
                 fg=MUTED, font=("微软雅黑", 9)).pack(anchor="w")

        # 右侧：运行状态 + 全局工具（体检 / 报告 / 诊断 / 解冻复核）
        right = tk.Frame(header, bg=CARD)
        right.pack(side="right", padx=20)
        tk.Label(right, text="● 守护运行中", bg=BLUE_LIGHT, fg=BLUE,
                 font=("微软雅黑", 9, "bold"), padx=12, pady=4).pack(anchor="e")
        tools = tk.Frame(right, bg=CARD)
        tools.pack(anchor="e", pady=(6, 0))
        tool_specs = [
            ("一键体检", self._run_health_check, "逐项检查 NTFS、路径、快照、权限与巡检时间，用红绿灯报告是否生效"),
            ("保护报告", self._export_report, "导出 A4 保护报告（HTML），可打印或另存为 PDF，用于汇报与交接"),
            ("复制诊断", self._copy_diagnostics, "把最近日志、版本、权限状态复制到剪贴板，直接发给技术支持"),
            ("解冻复核", self._open_unfreeze_policy, "企业定制版：开启口令复核或双人复核，防止误操作或私自解冻"),
        ]
        for text, cmd, tip in tool_specs:
            b = tk.Button(tools, text=text, command=cmd, bg=CARD, fg=BLUE,
                          activebackground=BLUE_LIGHT, activeforeground=BLUE,
                          relief="flat", bd=0, padx=8, pady=3,
                          highlightbackground="#BFDBFE", highlightthickness=1,
                          font=("微软雅黑", 8), cursor="hand2")
            b.pack(side="left", padx=(6, 0))
            ToolTip(b, tip)

    def _build_notebook(self) -> None:
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="x", padx=18, pady=(10, 4))
        self.tab_protect = tk.Frame(self.notebook, bg=BG)
        self.tab_freeze = tk.Frame(self.notebook, bg=BG)
        self.tab_help = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(self.tab_protect, text=" 定时保护 · 备份窗口 ")
        self.notebook.add(self.tab_freeze, text=" 一键冻结 · 永久只读 ")
        self.notebook.add(self.tab_help, text=" 使用说明 ")
        self.notebook.bind("<<NotebookTabChanged>>", lambda _e: self.root.after(50, self._on_tab_changed))
        self._build_protect_tab(self.tab_protect)
        self._build_freeze_tab(self.tab_freeze)
        self._build_help_tab(self.tab_help)

    def _on_tab_changed(self) -> None:
        if not hasattr(self, "notebook"):
            return
        try:
            cur = self.notebook.select()
        except tk.TclError:
            return
        if cur == str(self.tab_protect):
            self._update_guide()
        elif cur == str(self.tab_freeze):
            self._update_frozen_guide()

    # ------------------------------------------------------------------ #
    # 页一：定时保护
    # ------------------------------------------------------------------ #
    def _build_protect_tab(self, parent: tk.Frame) -> None:
        self.guide = tk.Frame(parent, bg="#EFF6FF", highlightbackground="#BFDBFE",
                              highlightthickness=1)
        self.guide.pack(fill="x", pady=(8, 0))
        self.guide_label = tk.Label(
            self.guide,
            text="操作步骤：① 点「添加任务」配置文件夹与时间段 → ② 在下方列表单击选中保护项 → "
                 "③ 点「加入保护」立即生效（未选中时请先单击表格中的一行）",
            bg="#EFF6FF", fg="#1E40AF", font=("微软雅黑", 9, "bold"),
            anchor="w", justify="left", padx=12, pady=7, wraplength=1000,
        )
        self.guide_label.pack(fill="x")

        bar = tk.Frame(parent, bg=BG, height=50)
        bar.pack(fill="x", pady=(8, 4))
        bar.pack_propagate(False)
        btns = [
            ("加入保护", self._protect_selected, "primary",
             "对列表选中的任务立即应用 NTFS 防护：窗口外全只读，窗口内限时允许备份写入。"
             "可按住 Ctrl / Shift 多选，或按 Ctrl+A 全选 = 命令行 protect（不填名称=全部）"),
            ("取消保护", self._unprotect_selected, "normal",
             "还原选中任务的原始 NTFS 权限，随时可解除定时保护（支持多选 / Ctrl+A 全部 = 命令行 unprotect）"),
            ("立即固化", self._freeze_all_immediate, "normal",
             "不等静置延迟，立刻把已加入保护的定时任务里全部文件固化为只读 = 命令行 freeze --immediate（备份脚本结尾用）"),
            ("添加任务", self._add_rule, "normal",
             "新增定时保护任务：指定备份文件夹、备份程序账户、允许备份的时间段与固化延迟"),
            ("编辑任务", self._edit_rule, "normal",
             "修改选中任务的文件夹、账户、时间段等配置"),
            ("删除任务", self._delete_rule, "normal",
             "从列表移除选中任务（不自动还原磁盘权限，请先取消保护）"),
            ("立即刷新", self._refresh_status_once, "normal",
             "立刻重新读取全部任务与冻结项的状态并刷新列表 = 命令行 status / frozen-status"),
            ("立即巡检", self._run_tick_now, "normal",
             "立刻执行一轮完整巡检（切换窗口、固化、修复被改动的权限、自保护检查）= 命令行 once"),
            ("开机自启", self._install_service, "normal",
             "注册 Windows 计划任务，登录时自动以最高权限启动守护"),
        ]
        for text, cmd, kind, tip in btns:
            bg = BLUE if kind == "primary" else (BLUE_LIGHT if kind == "help" else CARD)
            fg = "white" if kind == "primary" else (BLUE if kind == "help" else TEXT)
            btn = tk.Button(bar, text=text, command=cmd, bg=bg, fg=fg,
                            activebackground="#1D4ED8" if kind == "primary" else BLUE_LIGHT,
                            relief="flat", bd=0, padx=14, pady=7,
                            font=("微软雅黑", 9, "bold" if kind in ("primary", "help") else "normal"),
                            cursor="hand2")
            btn.pack(side="left", padx=(0, 8))
            ToolTip(btn, tip)

        self.table_card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        self.table_card.pack(fill="x", pady=(4, 8))
        cols = ("name", "path", "status", "windows", "freeze", "items")
        self.tree = ttk.Treeview(self.table_card, columns=cols, show="headings",
                                 selectmode="extended", height=6)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<Control-a>", lambda _e: self._select_all(self.tree))
        self.tree.bind("<Control-A>", lambda _e: self._select_all(self.tree))
        headers = [("name", "保护项", 150), ("path", "文件夹路径", 250),
                   ("status", "当前状态", 200), ("windows", "备份时间段", 220),
                   ("freeze", "固化(分)", 70), ("items", "托管项", 65)]
        for key, title, width in headers:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, anchor="w")
        vs = ttk.Scrollbar(self.table_card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=6)
        vs.pack(side="right", fill="y", pady=6)

    # ------------------------------------------------------------------ #
    # 页二：一键冻结
    # ------------------------------------------------------------------ #
    def _build_freeze_tab(self, parent: tk.Frame) -> None:
        self.frozen_guide = tk.Frame(parent, bg="#ECFDF5", highlightbackground="#A7F3D0",
                                     highlightthickness=1)
        self.frozen_guide.pack(fill="x", pady=(8, 0))
        self.frozen_guide_label = tk.Label(
            self.frozen_guide,
            text="操作步骤：① 点「添加冻结文件夹」选择要锁定的文件夹 → ② 在下方列表单击选中 → "
                 "③ 点「一键冻结」立即锁定为只读（禁止删除，可复制）；需要恢复时点「解冻」",
            bg="#ECFDF5", fg="#065F46", font=("微软雅黑", 9, "bold"),
            anchor="w", justify="left", padx=12, pady=7, wraplength=1000,
        )
        self.frozen_guide_label.pack(fill="x")

        bar = tk.Frame(parent, bg=BG, height=50)
        bar.pack(fill="x", pady=(8, 4))
        bar.pack_propagate(False)
        btns = [
            ("一键冻结", self._freeze_selected, "primary",
             "对选中的文件夹立即冻结：只读、禁止新建/改写/删除，但可读取和复制，没有时间限制"),
            ("解冻", self._unfreeze_selected, "green",
             "对选中的已冻结文件夹解冻：按冻结前保存的快照完整还原原始 NTFS 权限"),
            ("添加冻结文件夹", self._add_frozen, "normal",
             "新增一个要冻结的文件夹条目（冻结范围为整个文件夹及全部子项）"),
            ("编辑", self._edit_frozen, "normal",
             "修改选中冻结项的名称或路径（已冻结的文件夹需先解冻才能修改）"),
            ("移除", self._remove_frozen, "normal",
             "从列表移除选中的冻结项（已冻结的需先解冻，不会自动还原磁盘权限）"),
        ]
        for text, cmd, kind, tip in btns:
            if kind == "primary":
                bg, fg, abg = BLUE, "white", "#1D4ED8"
            elif kind == "green":
                bg, fg, abg = GREEN_LIGHT, GREEN_DARK, "#BBF7D0"
            else:
                bg, fg, abg = CARD, TEXT, BLUE_LIGHT
            btn = tk.Button(bar, text=text, command=cmd, bg=bg, fg=fg,
                            activebackground=abg, relief="flat", bd=0, padx=14, pady=7,
                            font=("微软雅黑", 9, "bold" if kind in ("primary", "green") else "normal"),
                            cursor="hand2")
            btn.pack(side="left", padx=(0, 8))
            ToolTip(btn, tip)
        # 解冻复核状态（右上角小标签，点击也可打开设置）
        self.policy_label = tk.Label(bar, text="解冻复核：未开启", bg=BG, fg=MUTED,
                                     font=("微软雅黑", 9), cursor="hand2")
        self.policy_label.pack(side="right", padx=(0, 4))
        self.policy_label.bind("<Button-1>", lambda _e: self._open_unfreeze_policy())
        ToolTip(self.policy_label, "企业定制版：开启口令复核或双人复核，解冻前需验证口令；点击可设置")

        self.frozen_card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        self.frozen_card.pack(fill="x", pady=(4, 8))
        cols = ("name", "path", "status", "frozen_at", "items")
        self.frozen_tree = ttk.Treeview(self.frozen_card, columns=cols, show="headings",
                                        selectmode="extended", height=6)
        self.frozen_tree.bind("<<TreeviewSelect>>", self._on_frozen_select)
        self.frozen_tree.bind("<Control-a>", lambda _e: self._select_all(self.frozen_tree))
        self.frozen_tree.bind("<Control-A>", lambda _e: self._select_all(self.frozen_tree))
        headers = [("name", "冻结项", 150), ("path", "文件夹路径", 300),
                   ("status", "当前状态", 230), ("frozen_at", "冻结时间", 150),
                   ("items", "托管项", 70)]
        for key, title, width in headers:
            self.frozen_tree.heading(key, text=title)
            self.frozen_tree.column(key, width=width, anchor="w")
        vs = ttk.Scrollbar(self.frozen_card, orient="vertical", command=self.frozen_tree.yview)
        self.frozen_tree.configure(yscrollcommand=vs.set)
        self.frozen_tree.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=6)
        vs.pack(side="right", fill="y", pady=6)

    # ------------------------------------------------------------------ #
    # 引导条
    # ------------------------------------------------------------------ #
    def _on_tree_select(self, _event=None) -> None:
        if self._alert_active and not self.tree.selection():
            return
        self._alert_active = False
        self._update_guide()

    def _on_frozen_select(self, _event=None) -> None:
        if self._frozen_alert_active and not self.frozen_tree.selection():
            return
        self._frozen_alert_active = False
        self._update_frozen_guide()

    def _clear_guide_alert(self) -> None:
        self._alert_active = False
        self._update_guide()

    def _clear_frozen_alert(self) -> None:
        self._frozen_alert_active = False
        self._update_frozen_guide()

    def _update_guide(self, alert: str = "") -> None:
        if alert:
            self._alert_active = True
            self.guide.configure(bg="#FEF2F2", highlightbackground="#FCA5A5")
            self.guide_label.configure(bg="#FEF2F2", fg="#B91C1C", text="⚠ " + alert)
            self._flash_card(self.table_card)
            self.root.after(3500, self._clear_guide_alert)
            return
        if self._alert_active:
            return
        sel = self.tree.selection()
        name = ""
        if sel:
            vals = self.tree.item(sel[0], "values")
            name = vals[0] if vals else ""
        self.guide.configure(bg="#EFF6FF", highlightbackground="#BFDBFE")
        self.guide_label.configure(
            bg="#EFF6FF", fg="#1E40AF",
            text=(f"已选中「{name}」：点「加入保护」启用定时防护，点「取消保护」还原原始权限；"
                  "若尚未配置，请先点「添加任务」。")
            if name else
            "操作步骤：① 点「添加任务」配置文件夹与时间段 → ② 在下方列表单击选中保护项 → "
            "③ 点「加入保护」立即生效（未选中时请先单击表格中的一行）",
        )

    def _update_frozen_guide(self, alert: str = "") -> None:
        if alert:
            self._frozen_alert_active = True
            self.frozen_guide.configure(bg="#FEF2F2", highlightbackground="#FCA5A5")
            self.frozen_guide_label.configure(bg="#FEF2F2", fg="#B91C1C", text="⚠ " + alert)
            self._flash_card(self.frozen_card)
            self.root.after(3500, self._clear_frozen_alert)
            return
        if self._frozen_alert_active:
            return
        sel = self.frozen_tree.selection()
        if sel:
            vals = self.frozen_tree.item(sel[0], "values")
            name, status = (vals[0], vals[2]) if len(vals) >= 3 else ("", "")
            frozen = str(status).startswith("已冻结")
            text = (f"已选中「{name}」（{status}）：点「解冻」按原始权限完整恢复，恢复后可自由读写。"
                    if frozen else
                    f"已选中「{name}」（{status}）：点「一键冻结」立即锁定为只读（禁止删除，可复制）。")
        else:
            text = ("操作步骤：① 点「添加冻结文件夹」选择要锁定的文件夹 → ② 在下方列表单击选中 → "
                    "③ 点「一键冻结」立即锁定为只读（禁止删除，可复制）；需要恢复时点「解冻」")
        self.frozen_guide.configure(bg="#ECFDF5", highlightbackground="#A7F3D0")
        self.frozen_guide_label.configure(bg="#ECFDF5", fg="#065F46", text=text)

    def _flash_card(self, card: tk.Frame) -> None:
        """未选中时，用红框闪烁提醒用户点击表格行。"""
        card.configure(highlightbackground=RED, highlightthickness=2)
        self.root.after(900, lambda: card.configure(highlightbackground=BORDER, highlightthickness=1))

    # ------------------------------------------------------------------ #
    # 日志与底栏
    # ------------------------------------------------------------------ #
    def _build_log(self) -> None:
        box = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="both", expand=True, padx=18, pady=(0, 8))
        tk.Label(box, text="运行日志", bg=CARD, fg=TEXT,
                 font=("微软雅黑", 9, "bold")).pack(anchor="w", padx=10, pady=(6, 2))
        self.log_text = tk.Text(box, height=8, bg="#F8FAFC", fg=TEXT,
                                font=("Consolas", 9), relief="flat", wrap="none")
        self.log_text.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.log_text.configure(state="disabled")

    def _build_footer(self) -> None:
        foot = tk.Frame(self.root, bg=CARD, height=46)
        foot.pack(fill="x")
        foot.pack_propagate(False)
        top = tk.Frame(foot, bg=CARD)
        top.pack(fill="x", pady=(4, 0))
        tk.Label(top,
                 text=f"技术支持电话：{SUPPORT_PHONE}（手机微信同号）   |   官方网站：{OFFICIAL_SITE}",
                 bg=CARD, fg=MUTED, font=("微软雅黑", 9)).pack(side="left", padx=18)
        tk.Label(top, text="定时保护：窗口外全只读 → 窗口内限时写入 → 静置固化    |    一键冻结：只读 · 禁删 · 可复制 · 随时解冻",
                 bg=CARD, fg=BLUE, font=("微软雅黑", 9)).pack(side="right", padx=18)
        bottom = tk.Frame(foot, bg=CARD)
        bottom.pack(fill="x")
        tk.Label(bottom, text=CUSTOMIZE_NOTE, bg=CARD, fg=BLUE,
                 font=("微软雅黑", 9, "bold")).pack(side="left", padx=18)
        tk.Label(bottom, text=f"{APP_NAME_EN_FULL} · NTFS 权限级防勒索保护 · 备份窗口定时开放 · 文件夹一键冻结",
                 bg=CARD, fg=MUTED, font=("微软雅黑", 9)).pack(side="right", padx=18)

    # ------------------------------------------------------------------ #
    # 使用说明
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # 页三：使用说明（标签页内嵌，内容读取同目录 使用说明.txt）
    # ------------------------------------------------------------------ #
    def _build_help_tab(self, parent: tk.Frame) -> None:
        card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="both", expand=True, pady=(8, 0))
        head = tk.Frame(card, bg=CARD)
        head.pack(fill="x", padx=16, pady=(10, 6))
        tk.Label(head, text="使用说明", bg=CARD, fg=TEXT,
                 font=("微软雅黑", 11, "bold")).pack(side="left")
        tk.Label(head, text=APP_NAME_EN_FULL, bg=BLUE_LIGHT, fg=BLUE,
                 font=("微软雅黑", 9, "bold"), padx=8, pady=2).pack(side="left", padx=(10, 0))
        tk.Label(head, text="仅支持 Windows 系统 + 本机 NTFS 磁盘上的文件夹",
                 bg="#FEF3C7", fg="#92400E", font=("微软雅黑", 9, "bold"),
                 padx=10, pady=3).pack(side="left", padx=(12, 0))

        body = tk.Frame(card, bg=CARD)
        body.pack(fill="both", expand=True, padx=(14, 6), pady=(0, 8))
        txt = tk.Text(body, bg=CARD, fg=TEXT, font=("微软雅黑", 10), height=12,
                      relief="flat", wrap="word", padx=8, pady=6,
                      spacing1=1, spacing3=2, cursor="arrow",
                      selectbackground="#BFDBFE", selectforeground=TEXT)
        sb = ttk.Scrollbar(body, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self._fill_help_text(txt)
        txt.configure(state="disabled")
        txt.bind("<MouseWheel>",
                 lambda e: (txt.yview_scroll(int(-e.delta / 120), "units"), "break")[1])
        self.help_text = txt

    @staticmethod
    def _load_help_text() -> str:
        """读取使用说明：优先取随程序打包/同目录的 使用说明.txt，缺失时用内置摘要。"""
        candidates = [resource_path("使用说明.txt")]
        if getattr(sys, "frozen", False):
            candidates.append(os.path.join(os.path.dirname(sys.executable), "使用说明.txt"))
        candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "使用说明.txt"))
        for path in candidates:
            if os.path.isfile(path):
                for enc in ("utf-8-sig", "gbk"):
                    try:
                        with open(path, "r", encoding=enc) as fh:
                            text = fh.read().strip()
                        if text:
                            return text
                    except (OSError, UnicodeDecodeError):
                        continue
        return FALLBACK_HELP

    def _fill_help_text(self, txt: tk.Text) -> None:
        txt.tag_configure("title", font=("微软雅黑", 15, "bold"),
                          foreground="#1E3A8A", spacing3=2)
        txt.tag_configure("brand", font=("微软雅黑", 9), foreground=MUTED)
        txt.tag_configure("section", font=("微软雅黑", 11, "bold"),
                          foreground=BLUE, spacing1=14, spacing3=4)
        txt.tag_configure("sub", font=("微软雅黑", 10, "bold"),
                          foreground="#111827", spacing1=8, spacing3=2)
        txt.tag_configure("body", font=("微软雅黑", 10), foreground=TEXT,
                          lmargin1=2, lmargin2=2)
        txt.tag_configure("item", font=("微软雅黑", 10), foreground=TEXT,
                          lmargin1=22, lmargin2=34)
        txt.tag_configure("warn", font=("微软雅黑", 10), foreground="#B45309",
                          lmargin1=22, lmargin2=34)

        lines = self._load_help_text().splitlines()
        first_done = False
        in_scope = False   # 适用范围段落
        warn_block = False  # 「不支持…」列表：其下条目用警示色
        for raw in lines:
            line = raw.rstrip()
            if not line.strip():
                txt.insert("end", "\n", "body")
                continue
            stripped = line.lstrip(" \t\u3000")
            indent = len(line) - len(stripped)
            if not first_done:
                txt.insert("end", stripped + "\n", "title")
                first_done = True
                continue
            if stripped.startswith("【"):
                in_scope = stripped.startswith("【适用范围")
                warn_block = False
                txt.insert("end", stripped + "\n", "section")
                continue
            if stripped[:1] in "一二三四五六七八九十" and "、" in stripped[:3]:
                in_scope = False
                warn_block = False
                txt.insert("end", stripped + "\n", "sub")
                continue
            if in_scope and stripped.startswith("不支持"):
                warn_block = True
                txt.insert("end", stripped + "\n", "warn")
                continue
            if in_scope and stripped.startswith("支持："):
                warn_block = False
                txt.insert("end", stripped + "\n", "body")
                continue
            if stripped.startswith(("·", "-")) or indent >= 1:
                txt.insert("end", stripped + "\n", "warn" if (in_scope and warn_block) else "item")
                continue
            warn_block = False
            txt.insert("end", stripped + "\n", "body")

    # ------------------------------------------------------------------ #
    # 日志轮询与状态刷新
    # ------------------------------------------------------------------ #
    def _poll_log(self) -> None:
        try:
            while True:
                msg = self.log_queue.get_nowait()
                self.log_text.configure(state="normal")
                self.log_text.insert("end", msg + "\n")
                self.log_text.see("end")
                self.log_text.configure(state="disabled")
        except queue.Empty:
            pass
        self.root.after(300, self._poll_log)

    def _refresh_status(self) -> None:
        self._refresh_status_once()
        self.root.after(3000, self._refresh_status)

    def _refresh_status_once(self) -> None:
        # 定时保护表格：刷新时保留当前选中行（支持多选）
        keep = [i for i in self.tree.selection() if self.tree.exists(i)]
        rows = self.engine.status()
        self.tree.delete(*self.tree.get_children())
        for s in rows:
            self.tree.insert("", "end", iid=s["id"], values=(
                s["name"], s["path"], s["mode_text"], s["windows_desc"],
                s["freeze_minutes"], s["managed_items"],
            ))
        kept = [i for i in keep if self.tree.exists(i)]
        if kept:
            self.tree.selection_set(kept)
        elif not keep and rows:
            # 首次打开自动选中第一行，明确告诉用户下一步点「加入保护」
            self.tree.selection_set(rows[0]["id"])

        # 冻结表格：同样保留选中行
        fkeep = [i for i in self.frozen_tree.selection() if self.frozen_tree.exists(i)]
        frows = self.engine.frozen_status()
        self.frozen_tree.delete(*self.frozen_tree.get_children())
        for s in frows:
            self.frozen_tree.insert("", "end", iid=s["id"], values=(
                s["name"], s["path"], s["status_text"], s["frozen_at"] or "—",
                s["managed_items"],
            ))
        fkept = [i for i in fkeep if self.frozen_tree.exists(i)]
        if fkept:
            self.frozen_tree.selection_set(fkept)
        elif not fkeep and frows:
            self.frozen_tree.selection_set(frows[0]["id"])

        # 解冻复核状态标签
        mode = self.cfg.unfreeze_mode()
        if mode == "off":
            self.policy_label.configure(text="解冻复核：未开启", fg=MUTED)
        elif mode == "dual":
            self.policy_label.configure(text="● 解冻复核：双人复核已开启", fg="#B45309",
                                        font=("微软雅黑", 9, "bold"))
        else:
            self.policy_label.configure(text="● 解冻复核：口令复核已开启", fg="#B45309",
                                        font=("微软雅黑", 9, "bold"))

        self._update_guide()
        self._update_frozen_guide()

    # ------------------------------------------------------------------ #
    # 定时保护操作
    # ------------------------------------------------------------------ #
    @staticmethod
    def _select_all(tree: ttk.Treeview) -> str:
        items = tree.get_children()
        if items:
            tree.selection_set(items)
        return "break"

    def _selected_rule_ids(self) -> List[str]:
        return [i for i in self.tree.selection() if self.tree.exists(i)]

    def _selected_rule_id(self) -> Optional[str]:
        ids = self._selected_rule_ids()
        return ids[0] if ids else None

    def _require_selected(self, action: str) -> Optional[str]:
        rid = self._selected_rule_id()
        if not rid:
            self._update_guide(f"请先单击下方表格中的某一行选中保护项，再点「{action}」。")
            return None
        return rid

    def _protect_selected(self) -> None:
        rids = self._selected_rule_ids()
        if not rids:
            self._update_guide("请先单击下方表格中的某一行选中保护项，再点「加入保护」。")
            return
        if not is_admin():
            messagebox.showerror("权限不足", "请以管理员身份运行本工具。")
            return
        ok_names: List[str] = []
        fail_msgs: List[str] = []
        for rid in rids:
            self.cfg.set_rule_enabled(rid, True)
            rule = self.cfg.get_rule(rid)
            if not rule:
                continue
            if self.engine.protect_rule(rule):
                ok_names.append(rule["name"])
            else:
                reason = self.engine._state(rid).last_error or "未知原因"
                fail_msgs.append(f"{rule['name']}：{reason}")
        self._refresh_status_once()
        if not fail_msgs:
            messagebox.showinfo("完成", "已加入保护：\n" + "\n".join(ok_names))
        elif ok_names:
            messagebox.showwarning("部分完成",
                                   "已加入保护：\n" + "\n".join(ok_names) +
                                   "\n\n没有成功的：\n" + "\n".join(fail_msgs))
        else:
            messagebox.showerror("加入保护失败", "\n".join(fail_msgs))

    def _unprotect_selected(self) -> None:
        rids = self._selected_rule_ids()
        if not rids:
            self._update_guide("请先单击下方表格中的某一行选中保护项，再点「取消保护」。")
            return
        names = [(self.cfg.get_rule(r) or {}).get("name", r) for r in rids]
        tip = ("取消保护后文件夹将恢复为原始权限，确定继续？" if len(rids) == 1 else
               f"将取消以下 {len(rids)} 个任务的保护，文件夹恢复为原始权限：\n" + "\n".join(names) + "\n\n确定继续？")
        if not messagebox.askyesno("确认", tip):
            return
        if not is_admin():
            messagebox.showerror("权限不足", "请以管理员身份运行本工具。")
            return
        done: List[str] = []
        for rid in rids:
            self.cfg.set_rule_enabled(rid, False)
            rule = self.cfg.get_rule(rid)
            if rule and self.engine.unprotect_rule(rule):
                done.append(rule["name"])
        self._refresh_status_once()
        if done:
            messagebox.showinfo("完成", "已取消保护：\n" + "\n".join(done))

    def _freeze_all_immediate(self) -> None:
        """立即固化全部已加入保护的定时任务 = 命令行 freeze --immediate。"""
        if not is_admin():
            messagebox.showerror("权限不足", "请以管理员身份运行本工具。")
            return
        results = self.engine.freeze_all_immediate()
        self._refresh_status_once()
        if not results:
            messagebox.showinfo("立即固化", "当前没有已加入保护的定时任务，无需固化。\n"
                                          "请先在「定时保护」页选中任务并点「加入保护」。")
            return
        ok = [n for n, good in results if good]
        bad = [n for n, good in results if not good]
        if ok and not bad:
            messagebox.showinfo("固化完成", "已把以下任务的全部文件固化为只读：\n" + "\n".join(ok))
        else:
            messagebox.showwarning("固化结果",
                                   ("已固化：\n" + "\n".join(ok) + "\n\n" if ok else "")
                                   + "没有成功：" + "、".join(bad))

    def _run_tick_now(self) -> None:
        """立即巡检一次 = 命令行 once。"""
        self.engine.tick()
        self._refresh_status_once()
        messagebox.showinfo("巡检完成",
                            "已立即执行一轮巡检：切换备份窗口、固化超时文件、修复被改动的权限，\n"
                            "并检查常规保护与受保护副本。最新结果见运行日志与列表。")

    def _add_rule(self) -> None:
        dlg = RuleDialog(self.root)
        self.root.wait_window(dlg)
        if dlg.result:
            rule = self.cfg.add_rule(dlg.result)
            if rule["enabled"] and is_admin():
                self.engine.protect_rule(rule)
            self._refresh_status_once()

    def _edit_rule(self) -> None:
        rid = self._require_selected("编辑任务")
        if not rid:
            return
        old = self.cfg.get_rule(rid)
        dlg = RuleDialog(self.root, old)
        self.root.wait_window(dlg)
        if dlg.result:
            was_protected = next((s["protected"] for s in self.engine.status() if s["id"] == rid), False)
            dlg.result["id"] = rid
            updated = self.cfg.update_rule(rid, dlg.result)
            if was_protected and is_admin():
                # 保留最初的原始 ACL 快照，直接按新配置重新应用
                self.engine.apply_rule(updated, force=True)
            elif dlg.result["enabled"] and is_admin():
                self.engine.protect_rule(updated)
            self._refresh_status_once()

    def _delete_rule(self) -> None:
        rid = self._require_selected("删除任务")
        if not rid:
            return
        rule = self.cfg.get_rule(rid)
        if not messagebox.askyesno("确认", f"删除保护项「{rule['name']}」？\n磁盘上现有权限不会被自动还原，请先取消保护。"):
            return
        self.cfg.remove_rule(rid)
        self._refresh_status_once()

    def _install_service(self) -> None:
        ok, msg = install_service()
        if ok:
            messagebox.showinfo("完成", "已注册开机自启（登录时自动以最高权限启动守护）。")
        else:
            messagebox.showerror("注册失败", msg)

    # ------------------------------------------------------------------ #
    # 全局工具：一键体检 / 保护报告 / 复制诊断 / 解冻复核
    # ------------------------------------------------------------------ #
    def _run_health_check(self) -> None:
        """一键体检：逐项检查并弹窗给出红绿灯报告。"""
        self.root.configure(cursor="watch")
        self.root.update_idletasks()
        try:
            result = self.engine.health_check()
        except Exception as exc:
            messagebox.showerror("体检失败", f"体检执行出错：{exc}")
            return
        finally:
            self.root.configure(cursor="")
        HealthDialog(self.root, result)

    def _export_report(self) -> None:
        """生成并打开 A4 版式的保护报告（HTML，可打印或另存 PDF）。"""
        try:
            path = report_mod.export_report(self.engine)
        except Exception as exc:
            messagebox.showerror("报告生成失败", str(exc))
            return
        opened = False
        try:
            os.startfile(os.path.dirname(path))  # type: ignore[attr-defined]
            os.startfile(path)                    # type: ignore[attr-defined]
            opened = True
        except Exception:
            opened = False
        messagebox.showinfo(
            "保护报告已生成",
            f"报告已保存：\n{path}\n\n" +
            ("已用浏览器打开：在浏览器中按 Ctrl+P 可打印，或「另存为 PDF」。\n" if opened else
             "请用浏览器打开该文件后按 Ctrl+P 打印，或「另存为 PDF」。\n") +
            "内容包含：保护清单、当前状态、冻结时间、体检结论与联系方式，可用于汇报与交接留档。",
        )

    def _copy_diagnostics(self) -> None:
        """复制诊断信息到剪贴板，方便发给技术支持。"""
        try:
            text = report_mod.build_diagnostics(self.engine)
        except Exception as exc:
            messagebox.showerror("生成诊断信息失败", str(exc))
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update_idletasks()
        messagebox.showinfo(
            "已复制到剪贴板",
            "诊断信息已复制（版本、权限状态、保护快照、体检结论与最近日志）。\n"
            f"直接粘贴发给技术支持即可：电话 {SUPPORT_PHONE}（手机微信同号）、官网 {OFFICIAL_SITE}。",
        )

    def _open_unfreeze_policy(self) -> None:
        """解冻复核设置（企业定制版）。"""
        dlg = UnfreezePolicyDialog(self.root, self.cfg)
        self.root.wait_window(dlg)
        if dlg.saved:
            self._refresh_status_once()
            messagebox.showinfo("已保存", "解冻复核设置已保存：\n" + self.cfg.unfreeze_mode_text())

    # ------------------------------------------------------------------ #
    # 一键冻结操作
    # ------------------------------------------------------------------ #
    def _selected_frozen_ids(self) -> List[str]:
        return [i for i in self.frozen_tree.selection() if self.frozen_tree.exists(i)]

    def _selected_frozen_id(self) -> Optional[str]:
        ids = self._selected_frozen_ids()
        return ids[0] if ids else None

    def _require_frozen_selected(self, action: str) -> Optional[str]:
        fid = self._selected_frozen_id()
        if not fid:
            self._update_frozen_guide(f"请先单击下方冻结列表中的某一行选中文件夹，再点「{action}」。")
            return None
        return fid

    def _add_frozen(self) -> None:
        dlg = FrozenDialog(self.root)
        self.root.wait_window(dlg)
        if dlg.result:
            entry = self.cfg.add_frozen(dlg.result)
            self._refresh_status_once()
            if self.frozen_tree.exists(entry["id"]):
                self.frozen_tree.selection_set(entry["id"])

    def _freeze_selected(self) -> None:
        fids = self._selected_frozen_ids()
        if not fids:
            self._update_frozen_guide("请先单击下方冻结列表中的某一行选中文件夹，再点「一键冻结」。")
            return
        entries = [e for e in (self.cfg.get_frozen(i) for i in fids) if e]
        if not entries:
            return
        if not is_admin():
            messagebox.showerror("权限不足", "请以管理员身份运行本工具。")
            return
        todo = [e for e in entries if not self.engine.is_frozen(e)]
        if not todo:
            messagebox.showinfo("提示", "选中的文件夹都已经处于冻结状态，无需重复冻结。")
            return
        names = "\n".join(f"· {e['name']}（{e['path']}）" for e in todo)
        if not messagebox.askyesno(
            "确认冻结",
            f"将冻结以下 {len(todo)} 个文件夹：\n{names}\n\n"
            "冻结后：只读、禁止新建/改写/删除（可正常读取和复制），\n"
            "没有时间限制，需在本页点「解冻」才能恢复。确定继续？",
        ):
            return
        done: List[str] = []
        fail: List[str] = []
        for entry in todo:
            ok, msg = self.engine.freeze_folder(entry)
            if ok:
                self.cfg.update_frozen(entry["id"], {
                    "frozen": True,
                    "frozen_at": self.engine._frozen_cache_entry(
                        self.cfg.get_frozen(entry["id"])).get("frozen_at", ""),
                })
                done.append(msg)
            else:
                fail.append(f"{entry['name']}：{msg}")
        self._refresh_status_once()
        if done and not fail:
            messagebox.showinfo("冻结完成", "\n".join(done))
        elif done:
            messagebox.showwarning("部分完成", "已完成：\n" + "\n".join(done) +
                                   "\n\n没有成功：\n" + "\n".join(fail))
        else:
            messagebox.showerror("冻结失败", "\n".join(fail))

    def _unfreeze_selected(self) -> None:
        fids = self._selected_frozen_ids()
        if not fids:
            self._update_frozen_guide("请先单击下方冻结列表中的某一行选中文件夹，再点「解冻」。")
            return
        entries = [e for e in (self.cfg.get_frozen(i) for i in fids) if e]
        if not entries:
            return
        if not is_admin():
            messagebox.showerror("权限不足", "请以管理员身份运行本工具。")
            return
        frozen_entries = [e for e in entries if self.engine.is_frozen(e)]
        if not frozen_entries:
            messagebox.showinfo("提示", "选中的文件夹当前都未冻结，无需解冻。")
            return
        names = "\n".join(f"· {e['name']}（{e['path']}）" for e in frozen_entries)
        if not messagebox.askyesno(
            "确认解冻",
            f"将解冻以下 {len(frozen_entries)} 个文件夹：\n{names}\n\n"
            "解冻后将按冻结前的权限快照完整还原，文件夹恢复正常读写/删除。确定继续？",
        ):
            return
        # 解冻复核（企业定制版）：按策略弹出口令验证
        admin_pwd = review_pwd = ""
        mode = self.cfg.unfreeze_mode()
        if mode != "off":
            dlg = UnfreezeAuthDialog(self.root, mode, frozen_entries[0]["name"]
                                     if len(frozen_entries) == 1 else f"共 {len(frozen_entries)} 个文件夹")
            self.root.wait_window(dlg)
            if not dlg.result:
                return
            admin_pwd, review_pwd = dlg.result
        done: List[str] = []
        fail: List[str] = []
        for entry in frozen_entries:
            ok, msg = self.engine.unfreeze_folder(entry, admin_pwd, review_pwd)
            if ok:
                self.cfg.update_frozen(entry["id"], {"frozen": False, "frozen_at": ""})
                done.append(msg)
            else:
                fail.append(msg)
                if ("口令" in msg) or ("复核" in msg):
                    break  # 口令不正确：后面的不再尝试
        self._refresh_status_once()
        if done and not fail:
            messagebox.showinfo("解冻完成", "\n".join(done))
        elif done:
            messagebox.showwarning("部分完成", "已完成：\n" + "\n".join(done) +
                                   "\n\n没有成功：\n" + "\n".join(fail))
        else:
            messagebox.showerror("解冻失败", "\n".join(fail))

    def _edit_frozen(self) -> None:
        fid = self._require_frozen_selected("编辑")
        if not fid:
            return
        entry = self.cfg.get_frozen(fid)
        if entry and self.engine.is_frozen(entry):
            messagebox.showinfo("请先解冻", "该文件夹当前已冻结，如需修改名称或路径，请先点「解冻」。")
            return
        dlg = FrozenDialog(self.root, entry)
        self.root.wait_window(dlg)
        if dlg.result:
            self.cfg.update_frozen(fid, dlg.result)
            self._refresh_status_once()

    def _remove_frozen(self) -> None:
        fid = self._require_frozen_selected("移除")
        if not fid:
            return
        entry = self.cfg.get_frozen(fid)
        if entry and self.engine.is_frozen(entry):
            messagebox.showinfo("请先解冻", "该文件夹当前已冻结，移除前请先点「解冻」还原磁盘权限。")
            return
        if not messagebox.askyesno("确认", f"从列表移除冻结项「{entry['name']}」？"):
            return
        self.cfg.remove_frozen(fid)
        self._refresh_status_once()

    def on_close(self) -> None:
        if not messagebox.askokcancel(
            "退出", "退出后守护进程将停止，但文件夹已应用的只读保护与冻结仍然生效。\n"
                   "下次运行本工具可继续守护、取消保护或解冻。确定退出？"
        ):
            return
        self.engine.stop()
        self.root.destroy()


def run_gui(cfg: ConfigManager) -> int:
    if sys.platform != "win32":
        print("图形界面与 NTFS 保护仅支持 Windows 平台。")
        return 1
    if not ensure_admin_gui():
        return 0
    root = tk.Tk()
    engine = GuardEngine(cfg)
    app = MainWindow(root, cfg, engine)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()
    return 0
