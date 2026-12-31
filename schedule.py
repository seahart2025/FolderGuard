# -*- coding: utf-8 -*-
"""凌动文件夹守护神 - 多时间段调度引擎。

支持多个时间段、按星期筛选、跨午夜窗口（如 23:00-01:00）。
"""
from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Dict, List, Optional, Tuple

from config import DAY_CN, DAY_NAMES, validate_window


def _minutes(hhmm: str) -> int:
    h, m = hhmm.strip().split(":")
    return int(h) * 60 + int(m)


def day_matches(days: Optional[List[str]], dt: date) -> bool:
    """判断给定日期是否命中星期配置。"""
    if not days or "ALL" in days:
        return True
    idx = dt.weekday()  # Mon=0 ... Sun=6
    if "WEEKDAYS" in days and idx < 5:
        return True
    if "WEEKENDS" in days and idx >= 5:
        return True
    return DAY_NAMES[idx] in days


def _window_bounds(win: Dict[str, Any]) -> Tuple[int, int]:
    validate_window(win)
    return _minutes(win["start"]), _minutes(win["end"])


def window_status(win: Dict[str, Any], now: datetime) -> Tuple[bool, Optional[datetime]]:
    """返回 (是否处于该窗口内, 该窗口结束时刻)。

    跨午夜窗口按「起始日」匹配星期，并延续到次日结束时刻。
    """
    start_m, end_m = _window_bounds(win)
    days = win.get("days", ["ALL"])
    cur_m = now.hour * 60 + now.minute
    today = now.date()

    if start_m <= end_m:
        if start_m <= cur_m < end_m and day_matches(days, today):
            end_dt = datetime.combine(today, datetime.min.time()) + timedelta(minutes=end_m)
            return True, end_dt
        return False, None

    # 跨午夜窗口
    if cur_m >= start_m and day_matches(days, today):
        end_dt = datetime.combine(today + timedelta(days=1), datetime.min.time()) + timedelta(minutes=end_m)
        return True, end_dt
    if cur_m < end_m and day_matches(days, today - timedelta(days=1)):
        end_dt = datetime.combine(today, datetime.min.time()) + timedelta(minutes=end_m)
        return True, end_dt
    return False, None


def in_any_window(windows: List[Dict[str, Any]], now: Optional[datetime] = None) -> Tuple[bool, Optional[datetime]]:
    """返回 (当前是否处于任一备份窗口, 当前窗口结束时刻)。"""
    now = now or datetime.now()
    for win in windows or []:
        active, end_dt = window_status(win, now)
        if active:
            return True, end_dt
    return False, None


def next_window_start(windows: List[Dict[str, Any]], now: Optional[datetime] = None,
                      max_days: int = 8) -> Optional[datetime]:
    """查找未来下一次备份窗口的开始时刻。"""
    now = now or datetime.now()
    candidates: List[datetime] = []
    base = now.date()
    for offset in range(max_days + 1):
        day = base + timedelta(days=offset)
        for win in windows or []:
            days = win.get("days", ["ALL"])
            if not day_matches(days, day):
                continue
            start_m = _minutes(win["start"])
            dt = datetime.combine(day, datetime.min.time()) + timedelta(minutes=start_m)
            if dt > now:
                candidates.append(dt)
    return min(candidates) if candidates else None


def describe_days(days: Optional[List[str]]) -> str:
    if not days or "ALL" in days:
        return "每天"
    if "WEEKDAYS" in days:
        return "工作日"
    if "WEEKENDS" in days:
        return "周末"
    order = [d for d in DAY_NAMES if d in days]
    return "周" + "、".join(DAY_CN[d] for d in order)


def describe_windows(windows: List[Dict[str, Any]]) -> str:
    """生成便于界面展示的时间段中文描述。"""
    if not windows:
        return "未配置时间段（始终锁定）"
    parts = []
    for win in windows:
        parts.append(f"{describe_days(win.get('days'))} {win['start']}-{win['end']}")
    return "；".join(parts)
