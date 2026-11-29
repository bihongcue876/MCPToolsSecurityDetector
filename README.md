# MCP工具安全检测
> Model Context Protocol Tools Security Detector
>
> 基于MCP工具连接（黑盒形式）而检测部分信息安全专门项的MCP工具安全检测器
>
> 当前版本：v0.2.1

## 工具应用
1. 基于MCP的连接，用于MCP工具检测、使用、安全鉴定与受控验证（受控验证仅对服务器自身声明为只读的工具注入无害载荷，用于观察工具对异常输入的真实反应；非只读工具默认不纳入，需人工确认后方可执行；载荷不含破坏性操作）
2. 主要用于MCP服务器与工具的部分项目安全检查。

## 工具使用
1. 使用发布包：
    - 解压发布包到任意可写目录
    - Windows 双击 `mcpDetect.exe`；Linux 在终端执行 `./mcpDetect`（首次使用先 `chmod +x mcpDetect servers/*.sh`）
    - 基于界面使用
    - 发布包内含完整Python运行时与项目依赖，无需另行安装Python
    - Linux 版依赖系统提供 Qt 平台插件的 X11 库，桌面发行版一般已预装；精简安装可按需补装 `libxcb-icccm4`、`libxcb-keysyms1`、`libxcb-cursor0`、`libxkbcommon0`、`libxkbcommon-x11-0`
    - 示范服务器脚本外置在 `servers` 目录，由程序用自带运行时启动，因此目标机器同样不需要安装Python与fastmcp
    - 若要接入自建的Python服务器脚本，目标机器仍需具备对应的Python环境与依赖
2. 使用源码配置：
    - 确保使用环境中配置了python 3.14.4 的环境，在src目录下，基于pip下载有关包（`pip install -r requirements.txt`）
    - 启动src目录下的main.py（使用`.venv\Scripts\python main.py`启动，或先运行虚拟环境）
    - 基于界面使用

## 数据目录与升级
- 程序目录与数据目录分离：`_internal` 只含运行时与依赖，`data` 放服务器配置、设置、日志与记录，`servers` 放示范服务器脚本与双击启动器
- `data` 与 `servers` 都是可读可改的内容，替换程序目录升级时把两者一起拷到新版本目录即可保留全部配置与脚本改动
- 替换程序目录升级时，把旧版本的 data 目录拷贝到新版本目录即可保留全部配置与历史记录
- 也可把数据固定到其他位置：设置环境变量 MCPDETECT_DATA_DIR 指向目标目录，升级时数据不受影响

## 从源码构建
- Windows（Python 3.14）：在 `src` 下建虚拟环境并装依赖，然后回到项目根执行构建脚本
    ```bat
    cd src
    python -m venv .venv
    .venv\Scripts\pip install -r requirements.txt pyinstaller
    cd ..
    src\.venv\Scripts\python build_release.py
    ```
- Linux / macOS 本机构建（PyInstaller 不支持交叉编译，必须在目标系统上构建）：
    ```sh
    bash build_linux.sh
    ```
- 在 Windows 上用 WSL 构建 Linux 包：先把源码复制到 Linux 文件系统的家目录（在 `/mnt/d` 上创建虚拟环境会遇到权限与性能问题），再按上面的 Linux 方式构建
- 产物目录：`release/v<版本>-<平台>_<架构>/`，内含可执行文件、`_internal` 运行时、`servers` 脚本与启动器、`data` 配置
- 只重新组装发布包（复用已有 `dist/`）：`python build_release.py --assemble`

## 说明文档
- 请在仓库中查看使用帮助和服务器启动指南，暂且作为情况与配置说明。
## 其他备注
- 下载
    - 在git仓库的release之中可以下载（至少目前）
- 相关网址
    - GitHub仓库（略）
- 本项目详述：见仓库中随附的公共报告
- 本项目使用规则：为避免风险，不允许随便用，要求有基本的使用许可，如果需要，可以联系仓库所有者。对于更改项目内容的原则同上，为避免风险，禁止一切人随意更改，仅合作人员可以更改。