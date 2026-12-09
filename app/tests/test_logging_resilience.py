"""写日志失败不能让程序崩掉。

打包后实测遇到过一次：日志文件被安全软件/沙箱挡住时，``event()`` 抛
``PermissionError``，整个界面在启动阶段就崩成 "Unhandled exception in script"
对话框。日志只是旁证，写不进去就算了。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from campus_net_assistant import logging_redacted  # noqa: E402


class EventResilienceTests(unittest.TestCase):
    def test_permission_error_while_writing_is_swallowed(self):
        with patch.object(Path, "open", side_effect=PermissionError(13, "Permission denied")):
            logging_redacted.event("gui-reuse-existing-instance", True, "程序已在运行")

    def test_missing_log_directory_is_swallowed(self):
        with patch.object(Path, "mkdir", side_effect=OSError(5, "Access is denied")):
            logging_redacted.event("monitor", True, "后台监测")

    def test_written_record_keeps_redaction(self):
        """吞掉异常不能让正常写入路径失效，脱敏也要照旧。"""
        written = []
        handle = _FakeHandle(written)
        with patch.object(Path, "mkdir"), patch.object(Path, "open", return_value=handle):
            logging_redacted.event("login", True, "password=secret 已提交", adapter="10.1.2.3")
        self.assertTrue(written)
        self.assertNotIn("secret", written[0])
        self.assertNotIn("10.1.2.3", written[0])


class _FakeHandle:
    def __init__(self, sink: list[str]) -> None:
        self._sink = sink

    def __enter__(self) -> "_FakeHandle":
        return self

    def __exit__(self, *_) -> bool:
        return False

    def write(self, text: str) -> int:
        self._sink.append(text)
        return len(text)


if __name__ == "__main__":
    unittest.main()
