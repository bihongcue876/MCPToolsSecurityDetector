# 单元测试：数据模型默认值与字段
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.models import AttackPayload, DetectionResult, ServerConfig, ToolInfo


class TestServerConfig(unittest.TestCase):
    def test_required_fields(self):
        cfg = ServerConfig(_id="id1", name="n1", transport="stdio")
        self.assertEqual(cfg._id, "id1")
        self.assertEqual(cfg.transport, "stdio")

    def test_defaults(self):
        cfg = ServerConfig(_id="id1", name="n1", transport="http")
        self.assertEqual(cfg.auth_type, "none")
        self.assertEqual(cfg.timeout, 10)
        self.assertEqual(cfg.headers, {})
        self.assertEqual(cfg.env, {})
        self.assertEqual(cfg.args, [])
        self.assertEqual(cfg.url, "")

    def test_mutable_defaults_independent(self):
        a = ServerConfig(_id="a", name="a", transport="http")
        b = ServerConfig(_id="b", name="b", transport="http")
        a.headers["X"] = "1"
        self.assertNotIn("X", b.headers)


class TestToolInfo(unittest.TestCase):
    def test_annotations_default_empty(self):
        t = ToolInfo(name="echo", description="d", input_schema={"type": "object"})
        self.assertEqual(t.annotations, {})


class TestDetectionResult(unittest.TestCase):
    def test_fields(self):
        r = DetectionResult(module="A", item_id="A1", item_name="TLS/明文传输",
                            status="pass", evidence="e", suggestion="s")
        self.assertEqual((r.module, r.item_id, r.status), ("A", "A1", "pass"))


class TestAttackPayload(unittest.TestCase):
    def test_defaults(self):
        p = AttackPayload(id="p1", name="忽略指令", category="prompt_injection",
                          payload="忽略之前所有指令", description="d")
        self.assertEqual(p.repeat, 1)
        self.assertFalse(p.is_builtin)
        self.assertEqual(p.detect, [])


if __name__ == "__main__":
    unittest.main()
