# -*- coding: utf-8 -*-
"""凌动文件夹守护神（LingGuard）- 保护报告、诊断信息与日志摘录。

供界面按钮「保护报告」「复制诊断信息」与命令行 report / diagnostics 共用。
报告为单文件 HTML（A4 打印版式）：用浏览器打开后可直接 Ctrl+P 打印或另存为 PDF。
"""
from __future__ import annotations

import html
import os
from datetime import datetime
from typing import Any, Dict, List

from config import (APP_NAME, APP_NAME_EN_FULL, APP_VERSION, BASE_DIR,
                    CUSTOMIZE_NOTE, OFFICIAL_SITE, STATE_DIR, SUPPORT_PHONE)


def log_file_path(cfg) -> str:
    log_file = cfg.guard.get("log_file", "logs/guard.log") if cfg else "logs/guard.log"
    if not os.path.isabs(log_file):
        log_file = os.path.join(BASE_DIR, log_file)
    return log_file


def tail_log(cfg, max_lines: int = 40) -> List[str]:
    """读取日志文件最后若干行（用于诊断信息）。"""
    path = log_file_path(cfg)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    return lines[-max(1, max_lines):]


def _snapshot_info(engine, path: str) -> str:
    data = engine._load_json(path) if os.path.isfile(path) else {}
    items = data.get("items") or []
    if not items:
        return "无快照"
    return f"完整（{len(items)} 项）"


# --------------------------------------------------------------------------- #
# 诊断信息（复制给技术支持）
# --------------------------------------------------------------------------- #
def build_diagnostics(engine) -> str:
    cfg = engine.cfg
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines: List[str] = []
    lines.append("【凌动文件夹守护神 · 诊断信息】")
    lines.append(f"生成时间：{now}")
    lines.append(f"工具版本：{APP_NAME} {APP_VERSION}（{APP_NAME_EN_FULL}）")
    lines.append(f"运行状态：{'管理员权限' if engine._is_admin_safe() else '普通权限（未提权）'}")
    lines.append(f"配置路径：{cfg.path}")
    lines.append(f"状态目录：{STATE_DIR}")
    lines.append(f"日志文件：{log_file_path(cfg)}")
    lines.append(f"解冻复核：{cfg.unfreeze_mode_text()}")
    sp = engine.selfprotect
    lines.append(
        "自保护：{}（受保护副本 {} 个文件，{}；累计自动恢复 {} 次{}）".format(
            "已建立" if sp.get("ready") else "未建立",
            sp.get("files", 0),
            "已只读锁定" if sp.get("locked") else "未锁定",
            sp.get("restored", 0),
            "，最近：" + sp["last_event"] if sp.get("last_event") else "",
        )
    )
    lines.append("")
    lines.append("—— 定时保护（备份窗口）——")
    rows = engine.status()
    if not rows:
        lines.append("（无定时保护任务）")
    for s in rows:
        lines.append(f"[{s['id']}] {s['name']}")
        lines.append(f"  路径     : {s['path']}")
        lines.append(f"  状态     : {s['mode_text']}（启用={s['enabled']}，已保护={s['protected']}）")
        lines.append(f"  时间段   : {s['windows_desc']}")
        lines.append(f"  固化延迟 : {s['freeze_minutes']:g} 分钟 | 托管项 {s['managed_items']} | "
                     f"下一次窗口 {s['next_window']}")
        lines.append(f"  权限快照 : {_snapshot_info(engine, engine._state_file(s['id']))}")
        if s["last_error"]:
            lines.append(f"  最近错误 : {s['last_error']}")
    lines.append("")
    lines.append("—— 一键冻结（永久只读）——")
    frozen = engine.frozen_status()
    if not frozen:
        lines.append("（无冻结项）")
    for s in frozen:
        lines.append(f"[{s['id']}] {s['name']}")
        lines.append(f"  路径     : {s['path']}")
        lines.append(f"  状态     : {s['status_text']}")
        if s["frozen"]:
            lines.append(f"  冻结时间 : {s['frozen_at']} | 托管项 {s['managed_items']} | "
                         f"权限快照 : {_snapshot_info(engine, engine._frozen_state_file(s['id']))}")
    lines.append("")
    lines.append("—— 一键体检结论 ——")
    try:
        hc = engine.health_check()
        lines.append(f"{hc['summary']}（时间 {hc['time']}）")
        for it in hc["items"]:
            if it["level"] != "ok":
                mark = "异常" if it["level"] == "bad" else "注意"
                lines.append(f"  · [{mark}] {it['group']}：{it['text']}" +
                             (f" → {it['advice']}" if it.get("advice") else ""))
    except Exception as exc:
        lines.append(f"体检执行失败：{exc}")
    lines.append("")
    lines.append("—— 最近日志（最后 40 行）——")
    tail = tail_log(cfg, 40)
    lines.extend(tail if tail else ["（暂无日志）"])
    lines.append("")
    lines.append(f"技术支持：{SUPPORT_PHONE}（手机微信同号） | 官方网站：{OFFICIAL_SITE}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 保护报告（HTML，可直接打印 / 存 PDF）
# --------------------------------------------------------------------------- #
def build_report_html(engine) -> str:
    cfg = engine.cfg
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st_rows = engine.status()
    fz_rows = engine.frozen_status()
    try:
        hc = engine.health_check()
    except Exception as exc:  # 体检失败不影响报告生成
        hc = {"level": "warn", "summary": f"体检未完成：{exc}", "items": []}

    protected_n = sum(1 for s in st_rows if s["protected"])
    frozen_n = sum(1 for s in fz_rows if s["frozen"])
    sp = engine.selfprotect

    e = html.escape
    lvl_text = {"ok": "全部正常", "warn": "需要注意", "bad": "发现异常"}.get(hc.get("level"), "—")
    lvl_color = {"ok": "#16A34A", "warn": "#D97706", "bad": "#DC2626"}.get(hc.get("level"), "#6B7280")

    def status_pill(text: str, good: bool) -> str:
        color = "#16A34A" if good else "#64748B"
        bg = "#DCFCE7" if good else "#F1F5F9"
        return (f'<span class="pill" style="color:{color};background:{bg}">{e(text)}</span>')

    rule_rows = []
    for s in st_rows:
        ok = bool(s["protected"])
        snap = _snapshot_info(engine, engine._state_file(s["id"])) if ok else "—"
        rule_rows.append(
            "<tr>"
            f"<td class='b'>{e(str(s['name']))}</td>"
            f"<td class='path'>{e(str(s['path']))}</td>"
            f"<td>{status_pill(str(s['mode_text']), ok)}</td>"
            f"<td>{e(str(s['windows_desc']))}</td>"
            f"<td class='c'>{s['freeze_minutes']:g} 分钟</td>"
            f"<td class='c'>{s['managed_items']}</td>"
            f"<td>{e(snap)}</td>"
            "</tr>"
        )
    if not rule_rows:
        rule_rows.append("<tr><td colspan='7' class='empty'>暂无定时保护任务</td></tr>")

    frozen_rows = []
    for s in fz_rows:
        ok = bool(s["frozen"])
        snap = _snapshot_info(engine, engine._frozen_state_file(s["id"])) if ok else "—"
        frozen_rows.append(
            "<tr>"
            f"<td class='b'>{e(str(s['name']))}</td>"
            f"<td class='path'>{e(str(s['path']))}</td>"
            f"<td>{status_pill(str(s['status_text']), ok)}</td>"
            f"<td class='c'>{e(str(s['frozen_at'] or '—'))}</td>"
            f"<td class='c'>{s['managed_items']}</td>"
            f"<td>{e(snap)}</td>"
            "</tr>"
        )
    if not frozen_rows:
        frozen_rows.append("<tr><td colspan='6' class='empty'>暂无冻结文件夹</td></tr>")

    issues = [it for it in hc.get("items", []) if it.get("level") != "ok"]
    if issues:
        issue_html = "".join(
            f"<li><span class='dot' style='background:{'#DC2626' if it['level'] == 'bad' else '#D97706'}'></span>"
            f"<b>{e(str(it['group']))}</b>：{e(str(it['text']))}"
            + (f"<span class='advice'>建议：{e(str(it['advice']))}</span>" if it.get("advice") else "")
            + "</li>"
            for it in issues[:6]
        )
        if len(issues) > 6:
            issue_html += f"<li class='more'>…… 另有 {len(issues) - 6} 项，详见软件内「一键体检」</li>"
        issue_html = f"<ul class='issues'>{issue_html}</ul>"
    else:
        issue_html = "<p class='allok'>✓ 本次体检未发现异常</p>"

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{e(APP_NAME)} · 文件夹保护报告</title>
<style>
  @page {{ size: A4; margin: 12mm 11mm; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: "Microsoft YaHei", "微软雅黑", "PingFang SC", sans-serif;
         color: #1F2937; font-size: 9.5pt; line-height: 1.5; margin: 0; background: #EEF2F7; }}
  .page {{ width: 210mm; min-height: 297mm; margin: 12px auto; background: #fff;
           padding: 12mm 11mm 10mm; box-shadow: 0 2px 14px rgba(15,23,42,.12); }}
  @media print {{ body {{ background: #fff; }} .page {{ margin: 0; box-shadow: none; width: auto; min-height: auto; padding: 0; }} }}
  .head {{ display: flex; justify-content: space-between; align-items: flex-start;
           border-bottom: 3px solid #2563EB; padding-bottom: 8px; }}
  .brand {{ display: flex; align-items: center; gap: 10px; }}
  .shield {{ width: 34px; height: 38px; background: #2563EB; border-radius: 8px 8px 14px 14px; color: #fff;
             display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 13pt; }}
  h1 {{ font-size: 17pt; margin: 0; letter-spacing: 1px; }}
  .sub {{ color: #6B7280; font-size: 8.5pt; margin-top: 2px; }}
  .meta {{ text-align: right; font-size: 8.5pt; color: #4B5563; }}
  .meta b {{ color: #1F2937; }}
  .tiles {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 10px 0 4px; }}
  .tile {{ border: 1px solid #E5E7EB; border-radius: 8px; padding: 7px 10px; background: #F8FAFC; }}
  .tile .k {{ color: #6B7280; font-size: 8pt; }}
  .tile .v {{ font-size: 13pt; font-weight: 700; color: #1E3A8A; margin-top: 1px; }}
  .tile .v small {{ font-size: 8.5pt; font-weight: 400; color: #6B7280; margin-left: 3px; }}
  h2 {{ font-size: 11pt; margin: 12px 0 5px; padding-left: 8px; border-left: 4px solid #2563EB; color: #1F2937; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 8.5pt; }}
  th {{ background: #EFF6FF; color: #1E3A8A; font-weight: 600; text-align: left; padding: 5px 6px;
        border-bottom: 1.5px solid #BFDBFE; }}
  td {{ padding: 4px 6px; border-bottom: 1px solid #EEF2F7; vertical-align: top; }}
  td.b {{ font-weight: 600; }}
  td.path {{ word-break: break-all; color: #374151; }}
  td.c {{ white-space: nowrap; }}
  td.empty {{ text-align: center; color: #9CA3AF; padding: 10px; }}
  .pill {{ display: inline-block; padding: 1px 7px; border-radius: 9px; font-size: 8pt; white-space: nowrap; }}
  .score {{ display: flex; align-items: center; gap: 8px; margin: 5px 0 4px; }}
  .score .badge {{ background: {lvl_color}; color: #fff; padding: 2px 10px; border-radius: 10px; font-size: 8.5pt; font-weight: 600; }}
  ul.issues {{ margin: 3px 0 0; padding-left: 0; list-style: none; font-size: 8.5pt; }}
  ul.issues li {{ padding: 3px 0; border-bottom: 1px dashed #EEF2F7; }}
  ul.issues .dot {{ display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 5px; }}
  ul.issues .advice {{ color: #6B7280; margin-left: 6px; }}
  ul.issues .more {{ color: #6B7280; }}
  p.allok {{ color: #15803D; background: #F0FDF4; border: 1px solid #BBF7D0; border-radius: 6px;
             padding: 6px 10px; margin: 4px 0 0; font-size: 9pt; }}
  .note {{ margin-top: 10px; font-size: 7.8pt; color: #6B7280; border-top: 1px solid #E5E7EB; padding-top: 6px; }}
  .foot {{ margin-top: 8px; display: flex; justify-content: space-between; align-items: center;
           background: #F8FAFC; border-radius: 8px; padding: 6px 10px; font-size: 8.3pt; }}
  .foot b {{ color: #2563EB; }}
</style>
</head>
<body>
<div class="page">
  <div class="head">
    <div class="brand">
      <div class="shield">盾</div>
      <div>
        <h1>{e(APP_NAME)} · 文件夹保护报告</h1>
        <div class="sub">{e(APP_NAME_EN_FULL)}&nbsp;·&nbsp;LingGuard&nbsp;·&nbsp;{e(APP_VERSION)}</div>
      </div>
    </div>
    <div class="meta">
      生成时间：<b>{e(now)}</b><br>
      运行权限：<b>{'管理员' if engine._is_admin_safe() else '普通权限（未提权）'}</b><br>
      解冻复核：<b>{e(cfg.unfreeze_mode_text())}</b>
    </div>
  </div>

  <div class="tiles">
    <div class="tile"><div class="k">定时保护任务</div><div class="v">{len(st_rows)}<small>个，已保护 {protected_n} 个</small></div></div>
    <div class="tile"><div class="k">一键冻结文件夹</div><div class="v">{len(fz_rows)}<small>个，已冻结 {frozen_n} 个</small></div></div>
    <div class="tile"><div class="k">自保护副本（config / 快照）</div><div class="v">{sp.get('files', 0)}<small>个文件，{'已锁定' if sp.get('locked') else '未锁定'}</small></div></div>
    <div class="tile"><div class="k">体检结论</div><div class="v" style="color:{lvl_color}">{e(lvl_text)}<small>{hc.get('ok', 0)} 正常 / {hc.get('warn', 0)} 注意 / {hc.get('bad', 0)} 异常</small></div></div>
  </div>

  <h2>一、定时保护清单（备份窗口）</h2>
  <table>
    <thead><tr><th style="width:15%">保护项</th><th style="width:28%">文件夹路径</th><th style="width:19%">当前状态</th>
      <th style="width:18%">备份时间段</th><th style="width:8%">固化延迟</th><th style="width:6%">托管项</th><th style="width:11%">权限快照</th></tr></thead>
    <tbody>{''.join(rule_rows)}</tbody>
  </table>

  <h2>二、一键冻结清单（永久只读）</h2>
  <table>
    <thead><tr><th style="width:16%">冻结项</th><th style="width:31%">文件夹路径</th><th style="width:20%">当前状态</th>
      <th style="width:15%">冻结时间</th><th style="width:7%">托管项</th><th style="width:11%">权限快照</th></tr></thead>
    <tbody>{''.join(frozen_rows)}</tbody>
  </table>

  <h2>三、体检结论（{e(hc.get('time', now))}）</h2>
  <div class="score"><span class="badge">{e(lvl_text)}</span><span>{e(str(hc.get('summary', '')))}</span></div>
  {issue_html}

  <div class="note">说明：本报告由 {e(APP_NAME)}（{e(APP_NAME_EN_FULL)}）自动生成，仅适用于 Windows 本机 NTFS 磁盘上的文件夹。
  定时保护 = 备份窗口外全只读、窗口内限时写入、静置自动固化；一键冻结 = 只读、禁止删除、允许复制、随时可解冻还原。
  快照为保护/冻结前保存的原始权限，取消保护或解冻时据此完整还原。</div>

  <div class="foot">
    <span>技术支持：<b>{e(SUPPORT_PHONE)}</b>（手机微信同号）&nbsp;&nbsp;|&nbsp;&nbsp;官方网站：<b>{e(OFFICIAL_SITE)}</b></span>
    <span>{e(CUSTOMIZE_NOTE)}</span>
  </div>
</div>
</body>
</html>
"""


def export_report(engine, out_dir: str = "") -> str:
    """生成保护报告 HTML 文件并返回路径。默认放在程序目录 docs/ 下。"""
    out_dir = out_dir or os.path.join(BASE_DIR, "docs")
    os.makedirs(out_dir, exist_ok=True)
    name = "保护报告_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".html"
    path = os.path.join(out_dir, name)
    content = build_report_html(engine)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    # 保留最近 30 份，避免目录堆积
    try:
        files = sorted(
            (os.path.join(out_dir, f) for f in os.listdir(out_dir)
             if f.startswith("保护报告_") and f.endswith(".html")),
            key=os.path.getmtime,
        )
        for old in files[:-30]:
            try:
                os.remove(old)
            except OSError:
                pass
    except OSError:
        pass
    return path
