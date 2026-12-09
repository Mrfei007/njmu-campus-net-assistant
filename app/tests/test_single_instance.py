"""界面单实例（1.6.6）：双击不再多开一个界面进程。

判定"还有没有界面在跑"用的是内核对象所有权，不是"我创建过同名对象"：
  * 第一个进程拿到互斥体 → 正常创建界面；
  * 第二个进程拿不到 → 返回 None，经调用方退出，不建 QApplication/托盘/定时器；
  * 持有者被强杀（abandoned）→ 接管，避免界面再也打不开；
  * 已有窗口（老版本或不同权限级别）→ 即使互斥体可用也让位给已有窗口。
"""
from __future__ import annotations

import ctypes
import subprocess
import sys
import time
import unittest
from ctypes import wintypes
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from campus_net_assistant import single_instance  # noqa: E402

MUTEX = r"Local\NJMUCampusNetAssistant-TestGuiInstance"

HOLDER = r"""
import ctypes, sys, time
from ctypes import wintypes
api = ctypes.WinDLL("kernel32", use_last_error=True)
api.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
api.CreateMutexW.restype = wintypes.HANDLE
handle = api.CreateMutexW(None, True, sys.argv[1])
if not handle:
    sys.exit(3)
open(sys.argv[2], "w").write("ready")
time.sleep(float(sys.argv[3]))
"""


def _open_mutex(name: str):
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    api.OpenMutexW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    return api, api.OpenMutexW(0x100001, False, name)


@unittest.skipUnless(sys.platform == "win32", "单实例守卫只作用于 Windows")
class GuiInstanceLockTests(unittest.TestCase):
    def setUp(self):
        folder = ROOT / ".test-temp"
        folder.mkdir(parents=True, exist_ok=True)
        stamp = time.time_ns()
        self.ready = folder / f"gui-lock-ready-{stamp}.txt"
        self.addCleanup(lambda: self.ready.unlink(missing_ok=True))
        self.patches = [
            patch.object(single_instance, "GUI_MUTEX_NAME", MUTEX),
            patch.object(single_instance, "find_window_handle", return_value=0),
            patch.object(single_instance, "_held_lock", None),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def start_holder(self, seconds: float = 30.0, name: str = MUTEX) -> subprocess.Popen:
        process = subprocess.Popen(
            [sys.executable, "-P", "-c", HOLDER, name, str(self.ready), str(seconds)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.ready.exists():
                return process
            time.sleep(0.05)
        self.fail("holder process did not become ready")

    def test_first_instance_acquires_lock(self):
        lock = single_instance.acquire_gui_instance()
        self.assertIsNotNone(lock)
        self.assertTrue(lock.enforced)
        self.addCleanup(lock.release)
        api, handle = _open_mutex(MUTEX)
        self.assertTrue(handle, "拿到锁后互斥体应当存在")
        api.CloseHandle(handle)

    def test_second_call_in_same_process_is_refused(self):
        lock = single_instance.acquire_gui_instance()
        self.assertIsNotNone(lock)
        self.addCleanup(lock.release)
        self.assertIsNone(single_instance.acquire_gui_instance())

    def test_other_process_holding_mutex_blocks_start(self):
        holder = self.start_holder()
        self.assertIsNone(single_instance.acquire_gui_instance())
        holder.kill()
        holder.wait(timeout=10)

    def test_release_allows_next_instance(self):
        lock = single_instance.acquire_gui_instance()
        self.assertIsNotNone(lock)
        lock.release()
        again = single_instance.acquire_gui_instance()
        self.assertIsNotNone(again)
        self.addCleanup(again.release)

    def test_abandoned_mutex_is_taken_over(self):
        holder = self.start_holder()
        # 自己留一个句柄，保证持有者被杀后内核对象仍然存活（真正的 abandoned）。
        api, keepalive = _open_mutex(MUTEX)
        self.assertTrue(keepalive, "无法打开测试互斥体")
        self.addCleanup(api.CloseHandle, keepalive)
        holder.kill()
        holder.wait(timeout=10)
        lock = single_instance.acquire_gui_instance()
        self.assertIsNotNone(lock, "持有者异常退出后应当能接管，否则界面再也打不开")
        self.addCleanup(lock.release)

    def test_existing_window_wins_over_free_mutex(self):
        with patch.object(single_instance, "find_window_handle", return_value=0x1234):
            self.assertIsNone(single_instance.acquire_gui_instance())

    def test_mutex_failure_does_not_block_gui(self):
        with patch.object(single_instance, "_kernel32", side_effect=OSError("boom")):
            lock = single_instance.acquire_gui_instance()
        self.assertIsNotNone(lock, "互斥体建不出来时必须仍然允许打开界面")
        self.assertFalse(lock.enforced)


@unittest.skipUnless(sys.platform == "win32", "窗口消息只在 Windows 上存在")
class WindowWakeupTests(unittest.TestCase):
    def test_show_request_message_is_stable_and_nonzero(self):
        first = single_instance.show_request_message()
        second = single_instance.show_request_message()
        self.assertNotEqual(first, 0, "注册窗口消息失败时无法唤醒已有窗口")
        self.assertEqual(first, second)

    def test_is_windows_message_event(self):
        self.assertTrue(single_instance.is_windows_message_event(b"windows_generic_MSG"))
        self.assertTrue(single_instance.is_windows_message_event(b"windows_dispatcher_MSG"))
        self.assertFalse(single_instance.is_windows_message_event(b"xcb_generic_event_t"))
        self.assertFalse(single_instance.is_windows_message_event(None))

    def test_message_id_of_reads_message_number(self):
        message = single_instance._NativeMessage()
        message.message = 0xC123
        self.assertEqual(single_instance.message_id_of(ctypes.addressof(message)), 0xC123)

    def test_message_id_of_tolerates_bad_input(self):
        self.assertEqual(single_instance.message_id_of(0), 0)
        self.assertEqual(single_instance.message_id_of(None), 0)

    def test_activate_returns_false_without_window(self):
        with patch.object(single_instance, "find_window_handle", return_value=0):
            self.assertFalse(single_instance.activate_existing_window(attempts=1, interval=0))

    def test_activate_falls_back_to_show_window_for_old_instances(self):
        """旧版本进程不认识专有消息，必须靠 ShowWindow 兜底，否则窗口叫不出来。"""
        calls = []

        class FakeUser32:
            def PostMessageW(self, handle, message, wparam, lparam):
                calls.append("post")
                return True  # 投递成功，但旧进程不会处理 → 窗口仍然不可见

            def IsWindowVisible(self, handle):
                calls.append("visible")
                return False

            def IsIconic(self, handle):
                calls.append("iconic")
                return False

            def ShowWindow(self, handle, command):
                calls.append(("show", command))
                return True

            def SetForegroundWindow(self, handle):
                calls.append("foreground")
                return True

        with (
            patch.object(single_instance, "find_window_handle", return_value=0x1234),
            patch.object(single_instance, "_user32", return_value=FakeUser32()),
            patch.object(single_instance, "show_request_message", return_value=0xC123),
            patch.object(single_instance, "_wait_visible", return_value=False),
        ):
            self.assertTrue(single_instance.activate_existing_window(attempts=1, interval=0))
        self.assertIn("post", calls)
        self.assertIn(("show", single_instance.SW_SHOWNORMAL), calls)
        self.assertIn("foreground", calls)


@unittest.skipUnless(sys.platform == "win32", "窗口标题与类名只在 Windows 上存在")
class MainWindowLookupTests(unittest.TestCase):
    """同名辅助窗口必须让位给真正的主窗口。

    1.6.6 首次发布时用 ``FindWindowW`` 按标题找窗口，命中的是 Qt 托盘气泡的投影
    窗口（``Qt6111QWindowPopupDropShadowSaveBits``，标题与主窗口完全相同且默认可见）。
    消息投给了它，主窗口自然毫无反应，用户看到的就是"双击弹不出界面"。
    """

    def test_auxiliary_class_is_rejected(self):
        self.assertFalse(single_instance._looks_like_main_window(
            "qt6111qwindowpopupdropshadowsavebits"))
        self.assertFalse(single_instance._looks_like_main_window("qt6111trayiconmessagewindowclass"))
        self.assertTrue(single_instance._looks_like_main_window("qt6111qwindowicon"))

    def test_main_window_wins_over_same_titled_popup(self):
        windows = {0xAA: "qt6111qwindowpopupdropshadowsavebits", 0xBB: "qt6111qwindowicon"}

        def fake_matching(title, _windows=windows):
            return list(_windows)

        with (
            patch.object(single_instance, "_matching_windows", side_effect=fake_matching),
            patch.object(single_instance, "_window_class", side_effect=lambda h: windows[h]),
        ):
            self.assertEqual(single_instance.find_window_handle(), 0xBB)

    def test_falls_back_to_first_window_when_class_is_unknown(self):
        windows = {0xC1: "", 0xC2: ""}
        with (
            patch.object(single_instance, "_matching_windows", return_value=[0xC1, 0xC2]),
            patch.object(single_instance, "_window_class", side_effect=lambda h: windows[h]),
        ):
            self.assertEqual(single_instance.find_window_handle(), 0xC1)

    def test_no_window_returns_zero(self):
        with patch.object(single_instance, "_matching_windows", return_value=[]):
            self.assertEqual(single_instance.find_window_handle(), 0)

    def test_matching_windows_skips_different_titles(self):
        """枚举回调必须按标题过滤，不能把同进程的其它窗口也收进来。"""
        calls = []

        class FakeUser32:
            def EnumWindows(self, callback, param):
                calls.append("enum")
                for handle in (0x11, 0x22):
                    callback(handle, 0)
                return True

            def GetWindowTextLengthW(self, handle):
                return len("NJMU校园网自动化连接程序")

            def GetWindowTextW(self, handle, buffer, size):
                text = "别的窗口" if handle == 0x22 else "NJMU校园网自动化连接程序"
                buffer.value = text
                return len(text)

        with patch.object(single_instance, "_user32", return_value=FakeUser32()):
            self.assertEqual(single_instance._matching_windows("NJMU校园网自动化连接程序"), [0x11])
        self.assertIn("enum", calls)


if __name__ == "__main__":
    unittest.main()
