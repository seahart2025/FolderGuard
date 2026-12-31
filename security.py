# -*- coding: utf-8 -*-
"""凌动文件夹守护神 - 口令与解冻复核校验（零第三方依赖）。

口令不以明文保存：使用 PBKDF2-HMAC-SHA256 + 随机盐，只把盐和摘要写入 config.json。
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Tuple

PBKDF2_ROUNDS = 120_000
SALT_BYTES = 16

UNFREEZE_MODES = ("off", "password", "dual")
UNFREEZE_MODE_TEXT = {
    "off": "未开启",
    "password": "口令复核（解冻需管理员口令）",
    "dual": "双人复核（解冻需管理员口令 + 复核人口令）",
}


def make_secret(password: str, salt: str = "") -> Tuple[str, str]:
    """生成 (盐hex, 摘要hex)。未提供盐时随机生成。"""
    if not salt:
        salt = secrets.token_hex(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", (password or "").encode("utf-8"), bytes.fromhex(salt), PBKDF2_ROUNDS
    ).hex()
    return salt, digest


def verify_secret(password: str, salt: str, expected_hash: str) -> bool:
    """校验口令是否与保存的摘要一致（常量时间比较）。"""
    if not salt or not expected_hash:
        return False
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256", (password or "").encode("utf-8"), bytes.fromhex(salt), PBKDF2_ROUNDS
        ).hex()
    except ValueError:
        return False
    return hmac.compare_digest(digest, expected_hash)
