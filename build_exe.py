# -*- coding: utf-8 -*-
"""凌动文件夹守护神 - 一键打包 EXE。

用法：
    python build_exe.py            # 打包正式版（带管理员 UAC 清单）
    python build_exe.py --test     # 打包无 UAC 清单的测试版（用于自动化验证）

产物：
    dist/凌动文件夹守护神.exe          图形界面主程序（--windowed，无黑色控制台窗口）
    dist/凌动文件夹守护神_命令行.exe    命令行程序（--console，供备份脚本调用 freeze 等）
"""
from __future__ import annotations

import argparse
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
APP_NAME = "凌动文件夹守护神"
# 历史版本 EXE 文件名前缀，打包正式版时清理，避免目录里混放旧版
LEGACY_EXE_PREFIXES = ("凌动文件夹保护助手", "灵动文件夹保护工具")
ICON_PATH = os.path.join(HERE, "app.ico")
PNG_PATH = os.path.join(HERE, "app.png")
README_PATH = os.path.join(HERE, "使用说明.txt")  # 一并打进 EXE，供「使用说明」标签页内嵌显示


def _draw_shield(size: int = 256):
    """绘制蓝色盾牌 + 白色锁形图标（PIL Image）。"""
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 256.0
    shield = [
        (128 * s, 14 * s), (224 * s, 46 * s), (224 * s, 130 * s),
        (208 * s, 194 * s), (166 * s, 230 * s), (128 * s, 246 * s),
        (90 * s, 230 * s), (48 * s, 194 * s), (32 * s, 130 * s),
        (32 * s, 46 * s),
    ]
    d.polygon(shield, fill=(37, 99, 235, 255))
    d.line(shield + [shield[0]], fill=(29, 78, 216, 255), width=max(2, int(6 * s)), joint="curve")
    inner = [(x * 0.87 + 128 * s * 0.13, y * 0.87 + 128 * s * 0.13) for x, y in shield]
    d.line(inner + [inner[0]], fill=(147, 197, 253, 210), width=max(2, int(3 * s)), joint="curve")
    d.arc([96 * s, 82 * s, 160 * s, 150 * s], 180, 360, fill=(255, 255, 255, 255), width=int(13 * s))
    d.rounded_rectangle([82 * s, 126 * s, 174 * s, 196 * s],
                        radius=int(12 * s), fill=(255, 255, 255, 255))
    d.ellipse([122 * s, 148 * s, 134 * s, 160 * s], fill=(37, 99, 235, 255))
    d.rounded_rectangle([126 * s, 157 * s, 130 * s, 178 * s],
                        radius=int(2 * s), fill=(37, 99, 235, 255))
    return img


def make_icons() -> None:
    """生成盾牌小图标：app.ico（多尺寸）与 app.png（界面用 64x64）。"""
    img = _draw_shield(256)
    img.save(ICON_PATH, format="ICO",
             sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
    img.resize((64, 64)).save(PNG_PATH, format="PNG")


def _build_one(name: str, windowed: bool, test_only: bool, work: str, dist: str) -> str:
    import PyInstaller.__main__ as pyi

    args = [
        os.path.join(HERE, "main.py"),
        "--name", name,
        "--onefile",
        "--windowed" if windowed else "--console",
        "--icon", ICON_PATH,
        "--add-data", f"{ICON_PATH};.",
        "--add-data", f"{PNG_PATH};.",
        "--add-data", f"{README_PATH};.",
        "--distpath", dist,
        "--workpath", work,
        "--specpath", work,
        "--noconfirm",
        "--clean",
        "--exclude-module", "numpy",
        "--exclude-module", "pandas",
        "--exclude-module", "matplotlib",
        "--exclude-module", "PIL",
        "--exclude-module", "pytest",
    ]
    if not test_only:
        args.append("--uac-admin")
    pyi.run(args)
    exe = os.path.join(dist, name + ".exe")
    if not os.path.isfile(exe):
        raise RuntimeError("打包未生成 EXE：" + exe)
    return exe


def build(test_only: bool = False, out_dir: str = "") -> list[str]:
    """打包。out_dir 为空时输出到 dist/（测试版为 build/test/）。

    说明：dist/ 里的旧 EXE 若正被运行中的进程占用，Windows 无法覆盖，
    此时可用 --out 指定另一个输出目录（如 release/）。
    """
    make_icons()
    if out_dir:
        dist = os.path.abspath(out_dir)
    else:
        dist = os.path.join(HERE, "build", "test") if test_only else os.path.join(HERE, "dist")
    work_root = os.path.join(HERE, "build", "work_test" if test_only else "work")
    os.makedirs(dist, exist_ok=True)
    suffix = "_测试" if test_only else ""

    gui_name = f"{APP_NAME}{suffix}"
    cli_name = f"{APP_NAME}_命令行{suffix}"
    out = [
        _build_one(gui_name, True, test_only, os.path.join(work_root, "gui"), dist),
        _build_one(cli_name, False, test_only, os.path.join(work_root, "cli"), dist),
    ]

    if not test_only:
        for fname in ("config.json", "使用说明.txt"):
            src = os.path.join(HERE, fname)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(dist, fname))
        # 清理旧名称 EXE
        for old in os.listdir(dist):
            if old.lower().endswith(".exe") and any(old.startswith(p) for p in LEGACY_EXE_PREFIXES):
                try:
                    os.remove(os.path.join(dist, old))
                except OSError:
                    pass
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--test", action="store_true", help="生成无 UAC 清单的测试版")
    p.add_argument("--out", default="", help="输出目录（默认 dist/；dist 中 EXE 被占用时可指定其他目录）")
    a = p.parse_args()
    for exe in build(a.test, a.out):
        print("BUILD OK:", exe, f"({os.path.getsize(exe) / 1024 / 1024:.2f} MB)")
