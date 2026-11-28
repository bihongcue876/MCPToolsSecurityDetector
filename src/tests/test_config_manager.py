# 单元测试：服务器配置 CRUD 与持久化（临时文件放项目 data/ 根下，不建子目录、不触碰 data/servers.json）
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from core.models import ServerConfig
from data.config_manager import ConfigManager


def make_cfg(cid: str) -> ServerConfig:
    return ServerConfig(_id=cid, name=f"srv-{cid}", transport="http", url="https://example.com/mcp")


class TestConfigManager(unittest.TestCase):
    def setUp(self):
        # 沙箱环境不允许在 data/ 子目录内创建文件，故临时文件直接放 data/ 根下，带进程号避免冲突
        base = Path(SRC).parent / "data"
        base.mkdir(parents=True, exist_ok=True)
        self.path = base / f"servers_test_{os.getpid()}.json"
        if self.path.exists():
            self.path.unlink()
        self.mgr = ConfigManager(path=self.path)

    def tearDown(self):
        try:
            self.path.unlink()
        except OSError:
            pass

    def test_add_ok(self):
        self.assertTrue(self.mgr.add(make_cfg("a")))
        self.assertEqual(len(self.mgr.get_all()), 1)

    def test_add_duplicate_id_rejected(self):
        self.mgr.add(make_cfg("a"))
        self.assertFalse(self.mgr.add(make_cfg("a")))

    def test_update_existing(self):
        self.mgr.add(make_cfg("a"))
        new = make_cfg("a")
        new.url = "https://changed.example/mcp"
        self.assertTrue(self.mgr.update("a", new))
        self.assertEqual(self.mgr.get_by_id("a").url, "https://changed.example/mcp")

    def test_update_missing(self):
        self.assertFalse(self.mgr.update("ghost", make_cfg("a")))

    def test_delete_existing(self):
        self.mgr.add(make_cfg("a"))
        self.assertTrue(self.mgr.delete("a"))
        self.assertIsNone(self.mgr.get_by_id("a"))

    def test_delete_missing(self):
        self.assertFalse(self.mgr.delete("ghost"))

    def test_persistence_roundtrip(self):
        self.mgr.add(make_cfg("a"))
        mgr2 = ConfigManager(path=self.path)
        self.assertIsNotNone(mgr2.get_by_id("a"))

    def test_load_corrupted_falls_back_empty(self):
        self.path.write_text("{broken json", encoding="utf-8")
        mgr2 = ConfigManager(path=self.path)
        self.assertEqual(mgr2.get_all(), [])

    def test_load_missing_file_empty(self):
        self.assertEqual(self.mgr.get_all(), [])


if __name__ == "__main__":
    unittest.main()
