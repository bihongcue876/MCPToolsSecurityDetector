# 测试说明

运行（在 src 目录下）：

```
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

共 41 项，全部基于标准库 unittest，无需额外安装：

| 文件 | 数量 | 覆盖 |
|---|---|---|
| test_utils.py | 23 | 判定基元：凭证特征、注入关键词、混淆字符、URL 提取、安全序列化、截断 |
| test_models.py | 6 | 数据模型默认值与可变默认字段隔离 |
| test_config_manager.py | 9 | 配置 CRUD、ID 去重、损坏 JSON 降级、持久化往返（临时文件放 data/ 根下） |
| test_detection_demo.py | 3 | 集成：demo_classic_vulnerable 8 项全量比对、基础服务器行为断言、注册表完整性 |

说明：
- 集成测试会真实拉起示范服务器子进程并执行 8 项检测，但不写 `data/record/`；
- 临时文件命名带进程号（`servers_test_<pid>.json`），不会触碰 `data/servers.json`；
- 测试不依赖网络，不访问任何远程服务器。
