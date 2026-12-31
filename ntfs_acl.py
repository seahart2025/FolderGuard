# -*- coding: utf-8 -*-
"""凌动文件夹守护神 - Windows NTFS ACL 引擎（零第三方依赖，ctypes 实现）。

五种 ACL 模板：

1. LOCKED      定时保护·窗口外：目录与文件全部只读，禁止创建/写入/改属性/
               改权限/夺所有权，保留 Administrators 的 WRITE_DAC 以便取消保护。
2. WINDOW_DIR  定时保护·窗口内目录：允许备份账户创建文件/子目录、读取、删除子项，
               不允许删除或改写目录本身、不允许改权限。
3. WRITABLE    定时保护·窗口内未固化文件（最后写入 <= N 分钟）：允许备份账户读写。
4. FROZEN      定时保护·窗口内已固化文件（最后写入 > N 分钟）：只读 + 禁止写入/
               追加/改属性/改扩展属性/改权限/取得所有权，但保留 DELETE（D），
               便于备份程序清理旧备份。
5. HARD_FREEZE 一键冻结：目录与全部子项永久只读（不受时间段限制），禁止新建、
               改写、删除（含目录自身与子项）、改属性/改权限/取得所有权，
               但允许读取与复制；保留 WRITE_DAC 供管理员一键解冻。

Deny ACE 始终排在 Allow ACE 之前；OWNER RIGHTS (S-1-3-4) 用于封堵
「文件所有者可隐式修改 DACL」这一常见绕过途径。
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
import time
from ctypes import wintypes
from typing import Dict, Iterable, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Windows 常量
# --------------------------------------------------------------------------- #
FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002          # 对目录 = 创建文件
FILE_APPEND_DATA = 0x0004         # 对目录 = 创建子目录
FILE_READ_EA = 0x0008
FILE_WRITE_EA = 0x0010
FILE_EXECUTE = 0x0020             # 对目录 = 遍历
FILE_DELETE_CHILD = 0x0040
FILE_READ_ATTRIBUTES = 0x0080
FILE_WRITE_ATTRIBUTES = 0x0100
DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
SYNCHRONIZE = 0x00100000
FILE_ALL_ACCESS = 0x001F01FF

READ_MASK = (FILE_READ_DATA | FILE_READ_EA | FILE_EXECUTE | FILE_READ_ATTRIBUTES |
             READ_CONTROL | SYNCHRONIZE)
DENY_WRITE_MASK = (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                   FILE_WRITE_ATTRIBUTES | WRITE_OWNER)
WRITABLE_MASK = (READ_MASK | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                 FILE_WRITE_ATTRIBUTES | DELETE)
WINDOW_DIR_MASK = (READ_MASK | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                   FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD)
FROZEN_ALLOW_MASK = READ_MASK | DELETE
# 一键冻结：拒绝一切写入与删除（含目录自身的 DELETE 与 FILE_DELETE_CHILD），
# 但不含 WRITE_DAC，保证管理员仍可修改 DACL 执行解冻。
HARD_FREEZE_DENY_MASK = (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                         FILE_WRITE_ATTRIBUTES | DELETE | FILE_DELETE_CHILD |
                         WRITE_OWNER)

SID_EVERYONE = "S-1-1-0"
SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
SID_USERS = "S-1-5-32-545"
SID_OWNER_RIGHTS = "S-1-3-4"

SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
SDDL_REVISION_1 = 1

TRUSTEE_IS_SID = 0
TRUSTEE_IS_NAME = 1
TRUSTEE_IS_USER = 1
TRUSTEE_IS_GROUP = 2
TRUSTEE_IS_WELL_KNOWN_GROUP = 5

SET_ACCESS = 2
DENY_ACCESS = 3

ERROR_SUCCESS = 0
FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
TOKEN_QUERY = 0x0008
TokenUser = 1

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    class TRUSTEE_W(ctypes.Structure):
        _fields_ = [
            ("pMultipleTrustee", ctypes.c_void_p),
            ("MultipleTrusteeOperation", ctypes.c_int),
            ("TrusteeForm", ctypes.c_int),
            ("TrusteeType", ctypes.c_int),
            ("ptstrName", ctypes.c_void_p),
        ]

    class EXPLICIT_ACCESS_W(ctypes.Structure):
        _fields_ = [
            ("grfAccessPermissions", wintypes.DWORD),
            ("grfAccessMode", ctypes.c_int),
            ("grfInheritance", wintypes.DWORD),
            ("Trustee", TRUSTEE_W),
        ]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    advapi32.SetEntriesInAclW.argtypes = [
        wintypes.ULONG, ctypes.POINTER(EXPLICIT_ACCESS_W),
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.SetEntriesInAclW.restype = wintypes.DWORD

    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD

    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL

    advapi32.ConvertStringSidToSidW.argtypes = [
        wintypes.LPWSTR, ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL

    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    advapi32.LookupAccountNameW.argtypes = [
        wintypes.LPWSTR, wintypes.LPWSTR, ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_int),
    ]
    advapi32.LookupAccountNameW.restype = wintypes.BOOL

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetFileAttributesW.argtypes = [wintypes.LPWSTR]
    kernel32.GetFileAttributesW.restype = wintypes.DWORD
    kernel32.SetFileAttributesW.argtypes = [wintypes.LPWSTR, wintypes.DWORD]
    kernel32.SetFileAttributesW.restype = wintypes.BOOL
    kernel32.GetVolumeInformationW.argtypes = [
        wintypes.LPWSTR, wintypes.LPWSTR, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
    ]
    kernel32.GetVolumeInformationW.restype = wintypes.BOOL
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.UINT


class AclError(RuntimeError):
    pass


def is_admin() -> bool:
    """当前进程是否具备管理员权限（UAC 提升后）。"""
    if not IS_WINDOWS:
        return False
    return bool(shell32.IsUserAnAdmin())


def win_path(path: str) -> str:
    """转换为 Win32 长路径形式（\\?\\ 前缀），避免 260 字符限制。"""
    p = os.path.abspath(path)
    if p.startswith("\\\\?\\"):
        return p
    if p.startswith("\\\\"):
        return "\\\\?\\UNC" + p[1:]
    return "\\\\?\\" + p


def filesystem_name(path: str) -> str:
    """返回目标所在卷的文件系统类型（如 NTFS）。"""
    if not IS_WINDOWS:
        return ""
    drive = os.path.splitdrive(os.path.abspath(path))[0]
    root = (drive or os.path.abspath(path).split(os.sep)[0]) + "\\"
    vol = ctypes.create_unicode_buffer(1024)
    ok = kernel32.GetVolumeInformationW(
        root, None, 0, None, None, None, vol, 1024
    )
    return vol.value if ok else ""


DRIVE_REMOTE = 4  # GetDriveTypeW：网络映射盘


def ntfs_unsupported_reason(path: str) -> str:
    """检查文件夹是否位于「本机 NTFS 磁盘」。返回空字符串表示支持，否则返回原因。

    本工具只对 Windows 本机 NTFS 分区上的文件夹生效（通过修改 NTFS 权限实现），
    FAT32/exFAT/ReFS 等文件系统、网络共享与映射盘均不支持。
    """
    if not IS_WINDOWS:
        return "本工具仅支持 Windows 系统。"
    raw = (path or "").strip()
    if not raw:
        return "路径为空。"
    if raw.startswith("\\\\") or raw.startswith("//"):
        return ("不支持网络共享路径（\\\\服务器\\共享）。\n"
                "本工具仅支持 Windows 本机 NTFS 磁盘上的文件夹（如 D:\\Backup）。")
    p = os.path.abspath(raw)
    drive = os.path.splitdrive(p)[0]
    if not drive:
        return ("请使用带盘符的本地绝对路径（如 D:\\Backup）。\n"
                "本工具仅支持 Windows 本机 NTFS 磁盘上的文件夹。")
    if IS_WINDOWS:
        try:
            dtype = kernel32.GetDriveTypeW(drive + "\\")
        except Exception:
            dtype = 0
        if dtype == 1:  # DRIVE_NO_ROOT_DIR：盘符不存在
            return (f"盘符「{drive}」不存在，请检查路径是否正确。\n"
                    "本工具仅支持 Windows 本机 NTFS 磁盘上的文件夹（如 D:\\Backup）。")
        if dtype == DRIVE_REMOTE:
            return (f"「{drive}」是网络映射盘，不支持保护。\n"
                    "本工具仅支持 Windows 本机 NTFS 磁盘上的文件夹（如 D:\\Backup）。")
        fs = filesystem_name(p)
        if fs and fs.upper() != "NTFS":
            return (f"「{drive}」是 {fs} 文件系统，不是 NTFS。\n"
                    "本工具仅支持 Windows 本机 NTFS 磁盘：NTFS 权限（ACL）是保护生效的基础，"
                    "FAT32 / exFAT 等没有权限机制，无法保护。")
    return ""


def get_attributes(path: str) -> int:
    attrs = kernel32.GetFileAttributesW(win_path(path))
    if attrs == INVALID_FILE_ATTRIBUTES:
        raise AclError(f"无法读取文件属性: {path} (err={ctypes.get_last_error()})")
    return attrs


def set_readonly(path: str, readonly: bool) -> None:
    attrs = get_attributes(path)
    want = attrs | FILE_ATTRIBUTE_READONLY if readonly else attrs & ~FILE_ATTRIBUTE_READONLY
    if want != attrs:
        if not kernel32.SetFileAttributesW(win_path(path), want):
            raise AclError(f"无法设置只读属性: {path} (err={ctypes.get_last_error()})")


def current_user_sid() -> str:
    """获取当前进程令牌所属用户的 SID 字符串。"""
    if not IS_WINDOWS:
        return SID_EVERYONE
    proc = kernel32.GetCurrentProcess()
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(proc, TOKEN_QUERY, ctypes.byref(token)):
        raise AclError(f"OpenProcessToken 失败 (err={ctypes.get_last_error()})")
    try:
        needed = wintypes.DWORD()
        # 第一次查询所需缓冲区大小（TokenUser 内包含可变长度的 SID）
        advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
        if needed.value < ctypes.sizeof(TOKEN_USER):
            raise AclError("GetTokenInformation 返回长度异常")
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, TokenUser, buf, needed.value, ctypes.byref(needed)):
            raise AclError(f"GetTokenInformation 失败 (err={ctypes.get_last_error()})")
        tu = TOKEN_USER.from_buffer(buf)
        sid_str = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_str)):
            raise AclError(f"ConvertSidToStringSidW 失败 (err={ctypes.get_last_error()})")
        try:
            return sid_str.value
        finally:
            kernel32.LocalFree(sid_str)
    finally:
        kernel32.CloseHandle(token)


def resolve_sid(principal: str) -> Tuple[str, int]:
    """将账户名（如 EXCELYUN\\seahart）或 SID 字符串解析为 (SID, TrusteeType)。"""
    p = (principal or "").strip()
    if not p:
        return current_user_sid(), TRUSTEE_IS_USER
    if p.upper().startswith("S-") and p[2].isdigit():
        return p, TRUSTEE_IS_USER
    if "\\" in p:
        domain, _, account = p.partition("\\")
    else:
        domain, account = None, p
    sid_size = wintypes.DWORD(256)
    domain_size = wintypes.DWORD(256)
    sid = ctypes.create_string_buffer(256)
    dom = ctypes.create_unicode_buffer(256)
    sid_type = ctypes.c_int()
    ok = advapi32.LookupAccountNameW(
        domain, account, sid, ctypes.byref(sid_size),
        dom, ctypes.byref(domain_size), ctypes.byref(sid_type),
    )
    if not ok:
        raise AclError(f"无法解析账户：{principal} (err={ctypes.get_last_error()})")
    sid_str = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(ctypes.cast(sid, ctypes.c_void_p),
                                           ctypes.byref(sid_str)):
        raise AclError("ConvertSidToStringSidW 失败")
    try:
        return sid_str.value, TRUSTEE_IS_GROUP if sid_type.value in (2, 3, 4, 5, 6, 9) else TRUSTEE_IS_USER
    finally:
        kernel32.LocalFree(sid_str)


def get_sddl(path: str) -> str:
    """读取当前对象 DACL 的 SDDL 表示（用于校验与原始备份）。"""
    p_sd = ctypes.c_void_p()
    res = advapi32.GetNamedSecurityInfoW(
        win_path(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        None, None, None, None, ctypes.byref(p_sd),
    )
    if res != ERROR_SUCCESS:
        raise AclError(f"GetNamedSecurityInfoW 失败: {path} (err={res})")
    try:
        sddl = wintypes.LPWSTR()
        length = wintypes.ULONG()
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            p_sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
            ctypes.byref(sddl), ctypes.byref(length),
        ):
            raise AclError(f"SDDL 转换失败: {path}")
        try:
            return sddl.value or ""
        finally:
            kernel32.LocalFree(sddl)
    finally:
        kernel32.LocalFree(p_sd)


def restore_sddl(path: str, sddl: str, protected: bool = False) -> None:
    """用 SDDL 还原 DACL。protected=True 时阻止父目录后续传播覆盖。"""
    p_sd = ctypes.c_void_p()
    length = wintypes.ULONG()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, ctypes.byref(p_sd), ctypes.byref(length),
    ):
        raise AclError(f"无法解析备份 SDDL: {path}")
    try:
        present = wintypes.BOOL()
        p_dacl = ctypes.c_void_p()
        defaulted = wintypes.BOOL()
        if not advapi32.GetSecurityDescriptorDacl(p_sd, ctypes.byref(present),
                                                  ctypes.byref(p_dacl), ctypes.byref(defaulted)):
            raise AclError(f"GetSecurityDescriptorDacl 失败: {path}")
        flags = DACL_SECURITY_INFORMATION | (
            PROTECTED_DACL_SECURITY_INFORMATION if protected
            else UNPROTECTED_DACL_SECURITY_INFORMATION
        )
        res = advapi32.SetNamedSecurityInfoW(
            win_path(path), SE_FILE_OBJECT, flags,
            None, None, p_dacl if present.value else None, None,
        )
        if res != ERROR_SUCCESS:
            raise AclError(f"还原 ACL 失败: {path} (err={res})")
    finally:
        kernel32.LocalFree(p_sd)


def iter_entries(root: str, recursive: bool = True) -> List[str]:
    """枚举目标下的目录与文件（根目录在前），跳过符号链接/联接点。"""
    root = os.path.abspath(root)
    if not os.path.exists(root):
        raise AclError(f"目标路径不存在：{root}")
    result = [root]
    if not recursive:
        return result
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if not _is_link(os.path.join(dirpath, d))]
        for d in dirnames:
            result.append(os.path.join(dirpath, d))
        for f in filenames:
            full = os.path.join(dirpath, f)
            if not _is_link(full):
                result.append(full)
    return result


def _is_link(path: str) -> bool:
    try:
        return bool(get_attributes(path) & FILE_ATTRIBUTE_REPARSE_POINT)
    except AclError:
        return False


OBJECT_INHERIT_ACE = 0x01
CONTAINER_INHERIT_ACE = 0x02
DIR_INHERIT_FLAGS = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE


def _build_acl(specs: List[Tuple[str, int, int, int]], inherit: int = 0) -> ctypes.c_void_p:
    """根据 (SID, mask, access_mode, trustee_type) 列表构造新的 DACL。"""
    keepalive = []
    arr = (EXPLICIT_ACCESS_W * len(specs))()
    for i, (sid, mask, mode, trustee_type) in enumerate(specs):
        psid = ctypes.c_void_p()
        if not advapi32.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
            raise AclError(f"无效 SID：{sid} (err={ctypes.get_last_error()})")
        keepalive.append(psid)
        ea = arr[i]
        ea.grfAccessPermissions = mask
        ea.grfAccessMode = mode
        ea.grfInheritance = inherit
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID
        ea.Trustee.TrusteeType = trustee_type
        ea.Trustee.ptstrName = psid.value
    p_new = ctypes.c_void_p()
    res = advapi32.SetEntriesInAclW(len(arr), arr, None, ctypes.byref(p_new))
    if res != ERROR_SUCCESS:
        raise AclError(f"SetEntriesInAclW 失败 (err={res})")
    return p_new


class NtfsAclEngine:
    """NTFS 权限操作封装。"""

    def __init__(self, backup_principal: str = "", admin_full_control: bool = True,
                 use_readonly_attr: bool = False):
        self.backup_sid, self.backup_type = resolve_sid(backup_principal)
        self.admin_mask = FILE_ALL_ACCESS if admin_full_control else (READ_MASK | WRITE_DAC)
        # 默认不设 FILE_ATTRIBUTE_READONLY：Windows 下只读属性会阻止 DeleteFile，
        # 即使 ACL 已授予 DELETE，导致备份程序无法清理旧备份。ACL 本身已足够严格。
        self.use_readonly_attr = use_readonly_attr

    def entries_for(self, mode: str, allow_delete: bool = True) -> List[Tuple[str, int, int, int]]:
        """生成指定模式的 ACE 规格列表（顺序即 DACL 中顺序，Deny 在前）。"""
        admin = (SID_ADMINISTRATORS, self.admin_mask, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP)
        system = (SID_SYSTEM, FILE_ALL_ACCESS, SET_ACCESS, TRUSTEE_IS_USER)
        backup_allow = (self.backup_sid, 0, SET_ACCESS, self.backup_type)

        if mode == "locked":
            # 窗口外：对所有人拒绝写/删/改属性/改权限/夺所有权（保留 WRITE_DAC 给管理员用于取消保护）
            return [
                (SID_EVERYONE, DENY_WRITE_MASK | DELETE | FILE_DELETE_CHILD,
                 DENY_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                system,
                (SID_ADMINISTRATORS, FILE_ALL_ACCESS, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (SID_USERS, READ_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (SID_OWNER_RIGHTS, READ_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
            ]

        if mode == "window_dir":
            dir_mask = WINDOW_DIR_MASK if allow_delete else (WINDOW_DIR_MASK & ~FILE_DELETE_CHILD)
            return [
                system,
                (SID_ADMINISTRATORS, FILE_ALL_ACCESS, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (self.backup_sid, dir_mask, SET_ACCESS, self.backup_type),
                (SID_USERS, READ_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
            ]

        if mode == "frozen":
            # 固化文件：拒绝备份账户写/追加/改属性/改扩展属性/取得所有权，保留 DELETE。
            # 不显式 Deny WRITE_DAC：否则当备份账户与运行本工具的管理员为同一账户时，
            # 程序自身也无法切换窗口态或取消保护。非管理员备份账户的 WRITE_DAC
            # 由 OWNER RIGHTS ACE 屏蔽所有者隐式权限 + 不授予显式 WDAC 来阻断；
            # 管理员组保留 WRITE_DAC 用于维护与取消保护。
            return [
                (self.backup_sid, DENY_WRITE_MASK,
                 DENY_ACCESS, self.backup_type),
                system,
                (SID_ADMINISTRATORS, FILE_ALL_ACCESS, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (self.backup_sid, FROZEN_ALLOW_MASK, SET_ACCESS, self.backup_type),
                (SID_OWNER_RIGHTS, FROZEN_ALLOW_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (SID_USERS, READ_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
            ]

        if mode == "writable":
            return [
                system,
                (SID_ADMINISTRATORS, FILE_ALL_ACCESS, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (self.backup_sid, WRITABLE_MASK, SET_ACCESS, self.backup_type),
                (SID_USERS, READ_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
            ]

        if mode == "hard_freeze":
            # 一键冻结：只读、禁删、可复制，无时间限制；
            # 管理员只保留 READ_MASK + WRITE_DAC（用于解冻，不能直接删除），
            # SYSTEM 保留 FILE_ALL_ACCESS 供系统维护；OWNER RIGHTS 屏蔽所有者隐式 WRITE_DAC。
            return [
                (SID_EVERYONE, HARD_FREEZE_DENY_MASK,
                 DENY_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                system,
                (SID_ADMINISTRATORS, READ_MASK | WRITE_DAC,
                 SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (SID_USERS, READ_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
                (SID_OWNER_RIGHTS, READ_MASK, SET_ACCESS, TRUSTEE_IS_WELL_KNOWN_GROUP),
            ]

        raise ValueError(f"未知 ACL 模式：{mode}")

    def apply(self, path: str, mode: str, allow_delete: bool = True) -> None:
        """对单个目录或文件应用指定 ACL 模板。

        顺序很关键：若开启只读属性，先设属性再写入拒绝写属性的 DACL；
        取消保护时反之（先还原 DACL，再还原属性），见 restore_original。
        """
        if not IS_WINDOWS:
            raise AclError("NTFS 权限保护仅支持 Windows 平台")
        is_dir = bool(get_attributes(path) & FILE_ATTRIBUTE_DIRECTORY)
        readonly = mode in ("locked", "frozen")
        attr_err: Optional[Exception] = None
        if not is_dir and self.use_readonly_attr:
            try:
                set_readonly(path, readonly)
            except Exception as exc:
                attr_err = exc  # 不阻断 ACL 生效，稍后重试
        # 目录 ACE 带 (OI)(CI) 继承，避免设置受保护 DACL 时将子项清空为 D:AI；
        # 子项随后各自设置显式 DACL（PROTECTED）覆盖为最终策略。
        inherit = DIR_INHERIT_FLAGS if is_dir and mode in ("locked", "window_dir", "hard_freeze") else 0
        p_new = _build_acl(self.entries_for(mode, allow_delete), inherit)
        try:
            flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            res = advapi32.SetNamedSecurityInfoW(
                win_path(path), SE_FILE_OBJECT, flags,
                None, None, p_new, None,
            )
            if res != ERROR_SUCCESS:
                raise AclError(f"设置 ACL 失败: {path} (err={res})")
        finally:
            kernel32.LocalFree(p_new)
        if attr_err and self.use_readonly_attr:
            set_readonly(path, readonly)

    def snapshot_original(self, root: str, recursive: bool, state_file: str) -> dict:
        """保存保护前的原始 ACL 与只读属性，供取消保护时还原。"""
        if os.path.exists(state_file):
            with open(state_file, "r", encoding="utf-8") as f:
                return json.load(f)
        items = []
        for p in iter_entries(root, recursive):
            items.append({
                "path": p,
                "sddl": get_sddl(p),
                "attrs": get_attributes(p),
            })
        data = {
            "root": os.path.abspath(root),
            "recursive": recursive,
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "items": items,
        }
        os.makedirs(os.path.dirname(state_file), exist_ok=True)
        tmp = state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, state_file)
        return data

    def restore_original(self, state_file: str) -> int:
        """还原原始 ACL 与属性，返回成功还原的条目数。"""
        if not os.path.exists(state_file):
            return 0
        with open(state_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        root = os.path.normcase(os.path.abspath(data.get("root", "")))
        items = sorted(data.get("items", []),
                       key=lambda it: (it["path"].count(os.sep), len(it["path"])), reverse=True)
        count = 0
        # 自底向上还原：子项固定为原始 DACL，最后根目录恢复继承
        for item in items:
            p = item["path"]
            if not os.path.exists(p):
                continue
            restore_sddl(p, item["sddl"], protected=(os.path.normcase(os.path.abspath(p)) != root))
            attrs = get_attributes(p)
            want = (attrs & ~FILE_ATTRIBUTE_READONLY) | (item["attrs"] & FILE_ATTRIBUTE_READONLY)
            if want != attrs:
                kernel32.SetFileAttributesW(win_path(p), want)
            count += 1
        return count
