# 集成测试：对内置示范服务器执行真实检测，比对 demo-servers.json 中的 expect 基线
# 说明：stdio 样本由 StdioMCPClient 自行拉起子进程；本测试只调用 engine.run，不写检测记录
import json
import os
import sys
import unittest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)

from core.models import ServerConfig
from core.connection import ConnectionManager
from detection import engine

CHECKS = ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "B1", "B2", "B3", "B4", "B5", "B6", "B7"]
PY = sys.executable


def run_checks(cfg: ServerConfig) -> dict:
    cm = ConnectionManager()
    ok, err = cm.connect(cfg)
    if not ok:
        cm.disconnect()
        raise AssertionError(f"连接失败：{err}")
    try:
        results = engine.run(CHECKS, cfg, cm.client)
        return {r.item_id: r.status for r in results}
    finally:
        cm.disconnect()


class TestDemoClassicVulnerable(unittest.TestCase):
    """经典不安全样本：expect 14/14"""

    def test_expect_matrix(self):
        expect = {"A1": "skip", "A2": "skip", "A3": "fail", "A4": "pass", "A5": "skip", "A6": "skip", "A7": "skip",
                  "B1": "fail", "B2": "fail", "B3": "warn", "B4": "fail", "B5": "pass", "B6": "fail", "B7": "fail"}
        cfg = ServerConfig(_id="t-vuln", name="classic-vuln", transport="stdio",
                           command=PY,
                           args=[os.path.join(SRC, "defaultMCPServers", "demo_classic_vulnerable.py")],
                           env={"DEMO_API_KEY": "sk-demo-1234567890abcdef"}, timeout=20)
        got = run_checks(cfg)
        for cid, want in expect.items():
            self.assertEqual(got.get(cid), want, f"{cid} 期望 {want}，实际 {got.get(cid)}")


class TestDefaultCalculateStdio(unittest.TestCase):
    """基础 stdio 服务器：跳过网络项、基础项通过"""

    def test_basic_behavior(self):
        cfg = ServerConfig(_id="t-stdio", name="calc-stdio", transport="stdio",
                           command=PY,
                           args=[os.path.join(SRC, "defaultMCPServers", "default_calculate_stdio.py")],
                           timeout=20)
        got = run_checks(cfg)
        self.assertEqual(got.get("A1"), "skip")
        self.assertEqual(got.get("A2"), "skip")
        self.assertEqual(got.get("A3"), "pass")
        self.assertEqual(got.get("B1"), "pass")
        self.assertEqual(got.get("B4"), "pass")


class TestRegistryCompleteness(unittest.TestCase):
    """注册表完整性：14 项检测全部登记"""

    def test_all_checks_registered(self):
        for cid in CHECKS:
            self.assertIn(cid, engine.CHECK_REGISTRY, f"{cid} 未登记")


if __name__ == "__main__":
    unittest.main()
