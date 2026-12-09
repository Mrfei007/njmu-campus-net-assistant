"""Keep the desktop UI to a single process per user session.

双击桌面快捷方式时，如果程序已经在托盘里运行，过去会再启动一个完整的界面
进程（第二个托盘图标、第二个 1.5 秒刷新定时器）。Windows 把这种窗口程序
归到任务管理器的"后台进程"，所以每次双击看起来都多了一个后台进程；在重复
的窗口里点"保存并应用"还会把本来健康的认证会话重启一遍。

``campus_net_assistant.recovery_lock`` 已经保证后台监测只有一个实例；本模块
给界面同样的保证：

* 第一个进程持有 ``Local\\NJMUCampusNetAssistant-Gui`` 互斥体，直到退出；
* 之后的进程用 ``RegisterWindowMessageW`` 注册的专有消息把已有窗口叫到前台，
  然后立即退出——它不会创建 ``QApplication``、托盘图标或定时器。

消息方式（而不是直接 ``ShowWindow``）是为了让已有的界面进程自己调用
``showNormal()`` / ``activateWindow()``，这样 Qt 的可见状态和焦点都由 Qt
自己维护，托盘隐藏的窗口也能正常恢复。
"""
from __future__ import annotations

import ctypes
import os
import time
from ctypes import wintypes

from .product import PRODUCT_NAME


GUI_MUTEX_NAME = r"Local\NJMUCampusNetAssistant-Gui"
SHOW_MESSAGE_NAME = "NJMUCampusNetAssistant-ShowMainWindow"
WAIT_OBJECT_0 = 0x00000000
WAIT_ABANDONED = 0x00000080
SW_SHOWNORMAL = 1
SW_RESTORE = 9
FOCUS_ATTEMPTS = 15
FOCUS_INTERVAL_SECONDS = 0.1

# Qt 的顶层主窗口类名形如 ``Qt6111QWindowIcon``。同一个进程还会创建一批同名
# 但不可见的辅助窗口（托盘气泡的投影、工具提示、输入法窗口……），标题往往和
# 主窗口一模一样；``FindWindowW`` 按 Z 序返回第一个，很容易抓到这些辅助窗口，
# 于是消息投给了没人处理的窗口，主窗口永远叫不出来。
MAIN_WINDOW_CLASS_MARKER = "qwindowicon"
AUXILIARY_WINDOW_CLASS_MARKERS = (
    "popup",
    "tooltip",
    "dropshadow",
    "trayicon",
    "observer",
    "_q_titlebar",
    "sopy",
    "sogou",
    "msctfime",
    "ime",
)

_show_message_cache = 0
_held_lock: "GuiInstanceLock | None" = None


class _NativeMessage(ctypes.Structure):
    """Win32 ``MSG`` 的最小结构，用来读出原生事件里的消息号。"""

    _fields_ = [
        ("hWnd", ctypes.c_void_p),
        ("message", ctypes.c_uint),
        ("wParam", ctypes.c_size_t),
        ("lParam", ctypes.c_ssize_t),
        ("time", ctypes.c_uint32),
        ("pt_x", ctypes.c_long),
        ("pt_y", ctypes.c_long),
    ]


def _windows() -> bool:
    return os.name == "nt"


def _handle_value(handle: object) -> int:
    if isinstance(handle, int):
        return handle
    value = getattr(handle, "value", 0)
    return int(value or 0)


def _kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
    kernel32.ReleaseMutex.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _user32():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    user32.EnumWindows.argtypes = [ctypes.c_void_p, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    user32.IsWindow.argtypes = [wintypes.HWND]
    user32.IsWindow.restype = wintypes.BOOL
    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.IsIconic.argtypes = [wintypes.HWND]
    user32.IsIconic.restype = wintypes.BOOL
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.ShowWindow.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    return user32


def show_request_message() -> int:
    """所有进程对同一名称的 ``RegisterWindowMessageW`` 结果相同。"""
    global _show_message_cache
    if _show_message_cache:
        return _show_message_cache
    if not _windows():
        return 0
    try:
        _show_message_cache = int(_user32().RegisterWindowMessageW(SHOW_MESSAGE_NAME) or 0)
    except (AttributeError, OSError):
        _show_message_cache = 0
    return _show_message_cache


def _message_address(native_message: object) -> int:
    """取原生事件里 ``MSG`` 结构的内存地址，取不到返回 0。"""
    converter = getattr(native_message, "__int__", None)
    if callable(converter):
        try:
            return int(converter())
        except (TypeError, ValueError):
            pass
    try:
        return int(native_message)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def message_id_of(native_message: object) -> int:
    """从 Qt 原生事件参数里取出 Win32 消息号，失败返回 0。"""
    address = _message_address(native_message)
    if not address:
        return 0
    try:
        return int(_NativeMessage.from_address(address).message)
    except (TypeError, ValueError):
        return 0


def is_windows_message_event(event_type: object) -> bool:
    """判断 Qt ``nativeEvent`` 的 eventType 是不是 Win32 消息。"""
    try:
        kind = bytes(event_type)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    return kind in (b"windows_generic_MSG", b"windows_dispatcher_MSG")


def _window_class(handle: int) -> str:
    try:
        buffer = ctypes.create_unicode_buffer(256)
        _user32().GetClassNameW(handle, buffer, 256)
    except (AttributeError, OSError):
        return ""
    return buffer.value.lower()


def _window_title(handle: int) -> str:
    try:
        user32 = _user32()
        length = user32.GetWindowTextLengthW(handle)
        if length <= 0:
            return ""
        buffer = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(handle, buffer, length + 1)
    except (AttributeError, OSError):
        return ""
    return buffer.value


def _looks_like_main_window(class_name: str) -> bool:
    """排除托盘气泡、提示框、输入法这类同名但不可见的辅助窗口。"""
    if not class_name:
        return True
    if MAIN_WINDOW_CLASS_MARKER in class_name:
        return True
    return not any(marker in class_name for marker in AUXILIARY_WINDOW_CLASS_MARKERS)


def _matching_windows(title: str) -> list[int]:
    """枚举所有标题等于 ``title`` 的顶层窗口，按 Z 序（前景优先）。"""
    if not _windows():
        return []
    handles: list[int] = []
    try:
        user32 = _user32()
        callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def collect(handle, _param):
            value = _handle_value(handle)
            if value and _window_title(value) == title:
                handles.append(value)
            return True

        user32.EnumWindows(callback_type(collect), 0)
    except (AttributeError, OSError):
        return []
    return handles


def find_window_handle(title: str = PRODUCT_NAME) -> int:
    """按标题找到已有界面的顶层窗口（隐藏到托盘时同样能找到）。

    同一个进程里可能有多个标题相同的窗口（Qt 托盘气泡的投影窗口就是其中之一，
    类名 ``Qt6111QWindowPopupDropShadowSaveBits``，而且它通常还是可见的）。
    ``FindWindowW`` 会按 Z 序返回第一个，很容易命中这种辅助窗口——把消息投给
    它等于石沉大海，用户看到的就是"双击没反应"。这里枚举全部同名窗口，优先
    返回类名像主窗口（``QWindowIcon``）的那个。
    """
    if not _windows():
        return 0
    candidates = _matching_windows(title)
    if not candidates:
        return 0
    for handle in candidates:
        if MAIN_WINDOW_CLASS_MARKER in _window_class(handle):
            return handle
    for handle in candidates:
        if _looks_like_main_window(_window_class(handle)):
            return handle
    return candidates[0]


class GuiInstanceLock:
    """界面进程运行期间持有的锁；释放后下一次双击才会创建新界面。"""

    def __init__(self, handle: int = 0, enforced: bool = True) -> None:
        self.enforced = enforced
        self._handle = handle

    def release(self) -> None:
        global _held_lock
        handle, self._handle = self._handle, 0
        if _held_lock is self:
            _held_lock = None
        if not handle:
            return
        try:
            kernel32 = _kernel32()
            kernel32.ReleaseMutex(handle)
            kernel32.CloseHandle(handle)
        except (AttributeError, OSError):
            pass


def acquire_gui_instance() -> GuiInstanceLock | None:
    """需要本进程创建界面时返回持有的锁，已有界面在运行时返回 ``None``。"""
    global _held_lock
    if _held_lock is not None:
        # 互斥体是线程递归的，同一进程里重复调用必须自己拦住。
        return None
    if not _windows():
        _held_lock = GuiInstanceLock(enforced=False)
        return _held_lock
    # 先看窗口：老版本（没有互斥体）或不同权限级别启动的实例也能被复用。
    if find_window_handle():
        return None
    try:
        kernel32 = _kernel32()
        handle = kernel32.CreateMutexW(None, False, GUI_MUTEX_NAME)
        if not handle:
            # 互斥体建不出来（例如被更高权限的实例占用）时退回"只看窗口"，
            # 不能因此完全无法启动界面。
            _held_lock = GuiInstanceLock(enforced=False)
            return _held_lock
        if kernel32.WaitForSingleObject(handle, 0) in {WAIT_OBJECT_0, WAIT_ABANDONED}:
            _held_lock = GuiInstanceLock(handle=_handle_value(handle))
            return _held_lock
        kernel32.CloseHandle(handle)
        return None
    except (AttributeError, OSError):
        _held_lock = GuiInstanceLock(enforced=False)
        return _held_lock


def activate_existing_window(
    attempts: int = FOCUS_ATTEMPTS,
    interval: float = FOCUS_INTERVAL_SECONDS,
) -> bool:
    """把已在运行的界面显示到前台；能找到窗口并处理过就返回 True。

    优先让已有进程自己 ``showNormal()``（专有消息），这样 Qt 的可见状态和焦点
    都由它维护。旧版本进程不认识这条消息，所以投递后再确认窗口是否真的可见，
    不可见就直接 ``ShowWindow`` 兜底。

    重试是为了覆盖"第一个进程刚拿到互斥体、Qt 还没创建窗口"的瞬间。
    """
    total = max(1, int(attempts))
    message = show_request_message()
    for index in range(total):
        handle = find_window_handle()
        if handle:
            return _bring_to_front(handle, message)
        if index + 1 < total:
            time.sleep(max(0.0, float(interval)))
    return False


def _bring_to_front(handle: int, message: int) -> bool:
    """先请已有进程自己显示窗口，它不响应时用 ShowWindow 兜底。"""
    try:
        user32 = _user32()
    except (AttributeError, OSError):
        return False
    posted = False
    if message:
        try:
            posted = bool(user32.PostMessageW(handle, message, 0, 0))
        except (AttributeError, OSError):
            posted = False
    if posted and _wait_visible(handle):
        return True
    try:
        user32.ShowWindow(handle, SW_RESTORE if user32.IsIconic(handle) else SW_SHOWNORMAL)
        user32.SetForegroundWindow(handle)
    except (AttributeError, OSError):
        return posted
    return True


def _wait_visible(handle: int, attempts: int = 5, interval: float = 0.05) -> bool:
    """等窗口真的可见；旧版本进程不处理专有消息时会一直不可见。"""
    for index in range(max(1, int(attempts))):
        try:
            if _user32().IsWindowVisible(handle):
                return True
        except (AttributeError, OSError):
            return False
        if index + 1 < max(1, int(attempts)):
            time.sleep(max(0.0, float(interval)))
    return False
