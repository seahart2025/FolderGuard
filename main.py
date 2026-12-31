# -*- coding: utf-8 -*-
"""凌动文件夹守护神 - 命令行入口（GUI 在 gui.py 中，仅启动时按需导入）。

两大功能：
  A. 定时保护（备份窗口）：按多个时间段控制备份文件夹权限，窗口内限时写入、静置固化
  B. 一键冻结（永久只读）：无时间限制，冻结后只读、禁止删除、可复制，随时解冻还原

用法：
  python main.py                    启动图形界面（含后台守护）
  python main.py gui                同上
  python main.py start              前台运行守护进程
  python main.py once               立即按当前时间巡检一次后退出
  python main.py status             查看定时保护任务与冻结项状态
  python main.py protect [名称]     加入定时保护（不填名称则全部）
  python main.py unprotect [名称]   取消定时保护（还原原始 ACL，不填名称则全部）
  python main.py freeze [名称]      立即执行一轮固化巡检（配合 --immediate 立刻固化全部文件）
  python main.py freeze-folder <路径> [--name 名称]   一键冻结文件夹（只读·禁删·可复制）
  python main.py unfreeze-folder <路径>               解冻文件夹（还原原始权限；开启解冻复核时需口令）
  python main.py frozen-status      查看冻结项状态
  python main.py health             一键体检（环境/NTFS/快照/权限/巡检时间，红绿灯结论）
  python main.py report             导出保护报告（HTML，可打印或另存 PDF）
  python main.py diagnostics        输出诊断信息（可复制给技术支持）
  python main.py install-service    注册开机自启（需管理员）
  python main.py uninstall-service  取消开机自启
"""
from __future__ import annotations

import argparse
import ctypes
import os
import sys

# --windowed 打包时无控制台，sys.stdout 可能为 None；重定向到空设备避免异常
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

from config import (APP_NAME, APP_NAME_EN_FULL, APP_VERSION, CUSTOMIZE_NOTE,
                    DEFAULT_CONFIG_PATH, OFFICIAL_SITE, SUPPORT_PHONE,
                    ConfigManager)
from guard import GuardEngine, install_service, uninstall_service
from ntfs_acl import is_admin, ntfs_unsupported_reason
import report as report_mod


def print_status(engine: GuardEngine) -> None:
    rows = engine.status()
    print("【定时保护 · 备份窗口】")
    if not rows:
        print("暂无定时保护任务。\n")
    for s in rows:
        print(f"[{s['id']}] {s['name']}")
        print(f"    路径        : {s['path']}")
        print(f"    状态        : {s['mode_text']}")
        print(f"    时间段      : {s['windows_desc']}")
        print(f"    当前窗口结束: {s['window_end'] or '-'}   下一次窗口: {s['next_window']}")
        print(f"    固化延迟    : {s['freeze_minutes']} 分钟    托管项: {s['managed_items']}")
        if s["last_error"]:
            print(f"    最近错误    : {s['last_error']}")
        print()
    frozen = engine.frozen_status()
    print("【一键冻结 · 永久只读】")
    if not frozen:
        print("暂无冻结项。")
    for s in frozen:
        print(f"[{s['id']}] {s['name']}")
        print(f"    路径        : {s['path']}")
        print(f"    状态        : {s['status_text']}")
        if s["frozen"]:
            print(f"    冻结时间    : {s['frozen_at']}    托管项: {s['managed_items']}")
        print()


def _find_frozen_entry(cfg: ConfigManager, target: str):
    entry = cfg.get_frozen(target)
    if entry:
        return entry
    norm = os.path.normcase(os.path.abspath(target))
    for e in cfg.frozen_folders:
        if os.path.normcase(os.path.abspath(e.get("path", ""))) == norm:
            return e
    return None


def _close_log(engine: GuardEngine) -> None:
    for h in list(engine.logger.handlers):
        if hasattr(h, "close"):
            h.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description=f"{APP_NAME} {APP_VERSION}（{APP_NAME_EN_FULL}）— 备份文件夹定时防勒索 + 文件夹一键冻结\n"
                    "仅支持 Windows 系统 + 本机 NTFS 磁盘上的文件夹（FAT32/exFAT、网络共享与映射盘不支持）\n"
                    f"{CUSTOMIZE_NOTE}\n"
                    f"技术支持电话：{SUPPORT_PHONE}（手机微信同号）  官方网站：{OFFICIAL_SITE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("action", nargs="?", default="gui",
                        choices=["gui", "start", "once", "status", "protect", "unprotect",
                                 "freeze", "freeze-folder", "unfreeze-folder", "frozen-status",
                                 "health", "report", "diagnostics",
                                 "install-service", "uninstall-service"])
    parser.add_argument("target", nargs="?", default="",
                        help="任务名称/ID（protect 等），或文件夹路径（freeze-folder / unfreeze-folder）")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="指定配置文件路径")
    parser.add_argument("--immediate", action="store_true",
                        help="配合 freeze 使用：不等静置延迟，立刻固化全部文件")
    parser.add_argument("--name", default="", help="配合 freeze-folder 使用：冻结项显示名称")
    parser.add_argument("--password", default="", help="配合 unfreeze-folder：解冻复核的管理员口令")
    parser.add_argument("--review", default="", help="配合 unfreeze-folder：双人复核的复核人口令")
    parser.add_argument("--output", default="", help="配合 report / diagnostics：输出文件路径")
    args = parser.parse_args()

    cfg = ConfigManager(args.config)

    if args.action == "gui":
        if sys.platform != "win32":
            print("图形界面与 NTFS 保护仅支持 Windows 平台。")
            return 1
        try:
            from gui import run_gui
        except ImportError as exc:
            print("无法加载图形界面（需要带 tkinter 的 Python，例如 python.org 官方安装包）。")
            print(f"详情：{exc}")
            return 1
        # 打包后双击启动 GUI 时关闭附加控制台窗口，保留 CLI 子命令的输出
        if getattr(sys, "frozen", False):
            try:
                ctypes.windll.kernel32.FreeConsole()
            except Exception:
                pass
        return run_gui(cfg)

    engine = GuardEngine(cfg)
    if args.action == "start":
        if sys.platform != "win32" or not is_admin():
            print("警告：未以管理员身份运行，NTFS 权限保护可能无法生效。")
        engine.run_forever()
        return 0

    if args.action == "once":
        engine.tick()
        print_status(engine)
        return 0

    if args.action == "status":
        print_status(engine)
        return 0

    if args.action == "frozen-status":
        rows = engine.frozen_status()
        if not rows:
            print("暂无冻结项。")
            return 0
        for s in rows:
            print(f"[{s['id']}] {s['name']}")
            print(f"    路径        : {s['path']}")
            print(f"    状态        : {s['status_text']}")
            if s["frozen"]:
                print(f"    冻结时间    : {s['frozen_at']}    托管项: {s['managed_items']}")
            print()
        return 0

    if args.action in ("protect", "unprotect"):
        if not is_admin():
            print("错误：请以管理员身份运行（右键 → 以管理员身份运行）。")
            return 1
        targets = [cfg.get_rule(args.target)] if args.target else cfg.rules
        if args.target and not targets[0]:
            print(f"未找到保护项：{args.target}")
            return 1
        for rule in targets:
            if not rule:
                continue
            if args.action == "protect":
                cfg.set_rule_enabled(rule["id"], True)
                ok = engine.protect_rule(cfg.get_rule(rule["id"]))
                if not ok:
                    print(f"[{rule['name']}] 加入保护失败：{engine._state(rule['id']).last_error}")
            else:
                cfg.set_rule_enabled(rule["id"], False)
                engine.unprotect_rule(cfg.get_rule(rule["id"]))
        _close_log(engine)
        return 0

    if args.action == "freeze":
        if not is_admin():
            print("错误：请以管理员身份运行（右键 → 以管理员身份运行）。")
            return 1
        targets = [cfg.get_rule(args.target)] if args.target else cfg.rules
        if args.target and not targets[0]:
            print(f"未找到保护项：{args.target}")
            return 1
        for rule in targets:
            if not rule:
                continue
            if not engine._state(rule["id"]).protected:
                print(f"[{rule['name']}] 未加入保护，请先执行 protect。")
                continue
            if args.immediate:
                rule = dict(rule)
                rule["freeze_after_minutes"] = 0
            engine.apply_rule(rule, force=True)
            print(f"[{rule['name']}] 固化巡检完成。")
        _close_log(engine)
        return 0

    if args.action == "freeze-folder":
        if not is_admin():
            print("错误：一键冻结需要管理员权限，请以管理员身份运行。")
            return 1
        if not args.target:
            print('错误：请提供文件夹路径，例如：freeze-folder "D:\\Archive"')
            return 1
        path = os.path.abspath(os.path.expandvars(os.path.expanduser(args.target)))
        if not os.path.isdir(path):
            print(f"文件夹不存在：{path}")
            return 1
        reason = ntfs_unsupported_reason(path)
        if reason:
            print(reason)
            return 1
        entry = _find_frozen_entry(cfg, path)
        if entry is None:
            entry = cfg.add_frozen({"path": path, "name": args.name or os.path.basename(path) or path})
        ok, msg = engine.freeze_folder(entry)
        if ok:
            info = engine._frozen_cache_entry(cfg.get_frozen(entry["id"]))
            cfg.update_frozen(entry["id"], {"frozen": True, "frozen_at": info.get("frozen_at", "")})
        print(msg)
        _close_log(engine)
        return 0 if ok else 1

    if args.action == "unfreeze-folder":
        if not is_admin():
            print("错误：解冻需要管理员权限，请以管理员身份运行。")
            return 1
        if not args.target:
            print('错误：请提供文件夹路径，例如：unfreeze-folder "D:\\Archive"')
            return 1
        entry = _find_frozen_entry(cfg, args.target)
        if entry is None:
            print(f"未找到冻结项：{args.target}")
            return 1
        # 解冻复核：开启口令/双人复核时，未在命令行提供口令则交互提示输入
        admin_pwd, review_pwd = args.password, args.review
        mode = cfg.unfreeze_mode()
        if mode != "off":
            import getpass
            if not admin_pwd and sys.stdin and sys.stdin.isatty():
                admin_pwd = getpass.getpass("请输入管理员口令（解冻复核）：")
            if mode == "dual" and not review_pwd and sys.stdin and sys.stdin.isatty():
                review_pwd = getpass.getpass("请输入复核人口令（双人复核）：")
            if not admin_pwd or (mode == "dual" and not review_pwd):
                print("提示：已开启解冻复核，请追加参数 --password <管理员口令>"
                      + (" --review <复核人口令>" if mode == "dual" else "") + "，或在交互窗口输入口令。")
        ok, msg = engine.unfreeze_folder(entry, admin_pwd, review_pwd)
        if ok:
            cfg.update_frozen(entry["id"], {"frozen": False, "frozen_at": ""})
        print(msg)
        _close_log(engine)
        return 0 if ok else 1

    if args.action == "health":
        hc = engine.health_check()
        mark = {"ok": "● 正常", "warn": "● 注意", "bad": "● 异常"}
        print(f"【一键体检】{hc['time']}")
        print(hc["summary"])
        print()
        last_group = None
        for it in hc["items"]:
            if it["group"] != last_group:
                print(f"── {it['group']} ──")
                last_group = it["group"]
            print(f"  {mark.get(it['level'], '·')}  {it['text']}")
            if it.get("advice") and it["level"] != "ok":
                print(f"         建议：{it['advice']}")
        _close_log(engine)
        return 0 if hc["level"] != "bad" else 2

    if args.action == "report":
        path = report_mod.export_report(engine, os.path.dirname(os.path.abspath(args.output)) if args.output else "")
        if args.output:
            try:
                import shutil as _shutil
                _shutil.move(path, args.output)
                path = args.output
            except Exception as exc:
                print(f"报告已生成，但另存到指定路径失败：{exc}")
        print(f"保护报告已生成：{path}")
        print("用浏览器打开后可按 Ctrl+P 打印，或「另存为 PDF」。")
        _close_log(engine)
        return 0

    if args.action == "diagnostics":
        text = report_mod.build_diagnostics(engine)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"诊断信息已保存：{args.output}")
        else:
            print(text)
        _close_log(engine)
        return 0

    if args.action == "install-service":
        ok, msg = install_service()
        print(("成功：" if ok else "失败：") + msg)
        return 0 if ok else 1

    if args.action == "uninstall-service":
        ok, msg = uninstall_service()
        print(("成功：" if ok else "失败：") + msg)
        return 0 if ok else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
