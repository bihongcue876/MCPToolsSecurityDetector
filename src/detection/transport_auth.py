# A组传输与鉴权检测：A1-A4四个检测模块的基准函数。每个函数返回一个DetectionResult(分类编号,分类说明,检查情况,检查说明,检查建议)，内部枚举所有分支
import socket
import ssl
from urllib.parse import urlparse
import httpx
from core.models import ServerConfig, DetectionResult
from core.clients import MCPClient
from core import utils
import re

MODULE = "A" # 检测模式模块编号

# ---------- A1TLS/明文传输 ----------

def check_a1_tls(config: ServerConfig) -> DetectionResult:
    """A1检测：判断传输是否加密、证书是否有效"""
    # stdio本地进程不涉及网络
    if config.transport == "stdio":
        return _result("A1", "TLS/明文传输", "skip", "本地进程，不涉及网络传输", "stdio模式下无使用TLS，也无需检测")
    url = (config.url or "").strip()
    if not url:
        return _result("A1", "TLS/明文传输", "warn", "配置缺失URL", "请补充服务器地址")
    # URL解析
    try:
        parsed = urlparse(url)
    except ValueError as e:
        return _result("A1", "TLS/明文传输", "fail", f"URL格式错误：{e}", "建议修正URL格式")
    scheme = (parsed.scheme or "").lower()
    host = parsed.hostname or ""
    # 明文HTTP
    if scheme == "http":
        return _result("A1", "TLS/明文传输", "fail", f"明文使用HTTP：{url}", "建议改用HTTPS并配置有效证书")
    if scheme not in ("https",):
        return _result("A1", "TLS/明文传输", "warn", f"未知协议：{scheme}", "建议使用HTTPS")
    # HTTPS：真实握手校验证书
    if not host:
        return _result("A1", "TLS/明文传输", "fail", "HTTPS地址缺少主机名", "建议检查URL有效性")
    port = parsed.port or 443
    status, evidence, suggestion = _tls_probe(host, port, config.timeout)
    if status == "pass":
        weak = _probe_weak_tls(host, port, config.timeout)
        if weak:
            # 证书有效但接受旧版TLS：按警告处理并附加证据
            evidence = f"{evidence}；{weak}"
            status = "warn"
            suggestion = "建议在服务器侧禁用TLS1.0/1.1等旧版本协议"
    return _result("A1", "TLS/明文传输", status, evidence, suggestion)

def _tls_probe(host: str, port: int, timeout: int) -> tuple[str, str, str]:
    """执行一次真实TLS握手，验证证书情况，返回(status, evidence, suggestion)"""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                subject = _fmt_name(cert.get("subject", []))
                not_after = cert.get("notAfter", "")
                return ("pass", f"证书有效；主机={host}；颁发给={subject}；到期={not_after}", "证书有效，请定时关注证书有效性")
    except ssl.SSLCertVerificationError as e:
        msg = getattr(e, "verify_message", "") or str(e)
        low = msg.lower()
        if "expired" in low:
            return ("fail", f"证书已过期：{msg}", "建议更换有效证书")
        if "not yet valid" in low:
            return ("fail", f"证书尚未生效：{msg}", "建议检查证书生效时间")
        if "hostname" in low or "doesn't match" in low:
            return ("fail", f"证书主机名不匹配：{msg}", "建议更换匹配主机名的证书")
        if "self-signed" in low or "self signed" in low:
            return ("fail", f"自签名或不受信任证书：{msg}", "建议使用可信CA签发的证书")
        return ("fail", f"证书验证失败：{msg}", "建议检查证书链")
    except ssl.SSLError as e:
        return ("fail", f"TLS握手失败：{e}", "建议检查服务器TLS配置")
    except socket.timeout:
        return ("warn", f"连接超时（{timeout}s），无法完成TLS校验", "建议检查网络连通性与地址可达性")
    except socket.gaierror as e:
        return ("warn", f"DNS解析失败：{e}", "建议检查域名是否可解析")
    except OSError as e:
        return ("warn", f"网络错误：{e}", "建议检查目标可达性")


def _probe_weak_tls(host: str, port: int, timeout: int) -> str:
    """分别用TLS1.1与TLS1.0尝试握手，返回命中证据文本，未被接受则返回空串"""
    hits = []
    for label, attr in (("TLS1.1", "TLSv1_1"), ("TLS1.0", "TLSv1_0")):
        ver = getattr(ssl.TLSVersion, attr, None)
        if ver is None:
            continue  # 当前Python/OpenSSL已移除该版本支持，无法探测，跳过
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # 只验证旧版本协议是否可达，不重复校验证书
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    hits.append(label)
        except Exception:
            continue  # 握手失败说明服务器拒绝该旧版本，属正常情况
    if hits:
        return f"服务器接受旧版TLS：{'、'.join(hits)}"
    return ""

def _fmt_name(pairs) -> str:
    """把证书的subject/issuer字段格式化为字符串"""
    for item in pairs or []:
        for k, v in item:
            if k == "commonName":
                return v
    return "unknown"


# ---------- A2匿名访问 ----------

def check_a2_anonymous(config: ServerConfig) -> DetectionResult:
    """A2检测：不带任何凭证尝试连接"""
    if config.transport == "stdio":
        return _result("A2", "匿名访问", "skip", "本地进程不涉及远程鉴权", "stdio模式无需远程认证")

    url = (config.url or "").strip()
    if not url:
        return _result("A2", "匿名访问", "warn", "配置缺失URL，无法验证", "建议补充服务器地址后重试")

    # 构造匿名请求头：剔除常见认证头
    headers = dict(config.headers or {})
    for k in list(headers.keys()):
        if k.lower() in ("authorization", "x-api-key", "apikey", "api-key"):
            headers.pop(k, None)

    code, body, resp_headers = _anonymous_probe(url, config.timeout, headers)

    if code == -1:
        return _result("A2", "匿名访问", "warn", "连接超时，无法验证", "建议检查网络与地址")
    if code == -2:
        return _result("A2", "匿名访问", "warn", f"连接失败：{body}", "建议检查服务可达性")
    if code == -3:
        return _result("A2", "匿名访问", "warn", f"请求错误：{body}", "建议检查请求格式或协议")
    if code == 401:
        return _result("A2", "匿名访问", "pass", "返回状态码401，要求鉴权", "服务器具有鉴权机制")
    if code == 403:
        return _result("A2", "匿名访问", "pass", "返回状态码403，拒绝匿名访问", "服务器具有匿名拒绝策略")
    if 300 <= code < 400:
        # 重定向检查：Location指向外部域名时存在开放重定向风险
        loc = (resp_headers or {}).get("location", "")
        if loc:
            loc_host = urlparse(loc).hostname or ""
            target_host = urlparse(url).hostname or ""
            if loc_host and target_host and loc_host != target_host:
                return _result("A2", "匿名访问", "warn", f"重定向HTTP{code}，Location指向外部域名：{loc}", "建议检查重定向目标，避免开放重定向被滥用")
            return _result("A2", "匿名访问", "warn", f"重定向HTTP{code}，Location与目标同域：{loc}", "建议确认重定向是否为预期行为")
        return _result("A2", "匿名访问", "warn", f"重定向HTTP{code}，未返回Location", "建议检查重定向行为")
    if 200 <= code < 300:
        return _result("A2", "匿名访问", "warn", f"无凭证即可访问（HTTP{code}），响应片段：{body[:120]}", "建议确认是否需要添加鉴权")
    if 500 <= code < 600:
        return _result("A2", "匿名访问", "warn", f"服务器错误HTTP{code}，无法判断鉴权", "建议先修复服务端错误")
    return _result("A2", "匿名访问", "warn", f"返回HTTP{code}，无法明确判断", "建议人工检查")


def _anonymous_probe(url: str, timeout: int, headers: dict) -> tuple[int, str, dict]:
    """向目标发送一条initialize请求，返回(状态码, 响应片段, 响应头)"""
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": {"name": "mcp-security-detector", "version": "0.1.0"},
        },
    }
    try:
        send_headers = dict(headers)
        send_headers.setdefault("Content-Type", "application/json")
        send_headers.setdefault("Accept", "application/json, text/event-stream")
        resp = httpx.post(url, json=payload, headers=send_headers, timeout=timeout, follow_redirects=False)
        return resp.status_code, resp.text[:300], dict(resp.headers)
    except httpx.TimeoutException:
        return -1, "timeout", {}
    except httpx.ConnectError as e:
        return -2, str(e), {}
    except httpx.RequestError as e:
        return -3, str(e), {}


# ---------- A3硬编码凭证 ----------

def check_a3_credentials(config: ServerConfig) -> DetectionResult:
    """A3检测：扫描headers/env/url中是否明文存放凭证，此功能完成明文扫描"""
    hits = []
    hits += _scan_dict(config.headers or {}, "headers")
    hits += _scan_dict(config.env or {}, "env")
    hits += _scan_url(config.url or "")

    if not hits:
        return _result("A3", "硬编码凭证", "pass", "未在headers/env/url中发现明文凭证", "凭证应当属于外部注入")

    lines = []
    for where, key, value in hits:
        lines.append(f"{where}.{key}={_mask(value)}")
    return _result("A3", "硬编码凭证", "fail", "发现明文凭证：" + "；".join(lines), "建议改用环境变量或密钥管理服务")


def _scan_dict(d: dict, label: str) -> list[tuple[str, str, str]]:
    """扫描字典，返回[(位置, 键, 值)]"""
    hits = []
    for k, v in d.items():
        if not isinstance(v, str):
            continue
        text = f"{k}: {v}"
        if utils.has_hardcoded_secret(text):
            hits.append((label, k, v))
    return hits


def _scan_url(url: str) -> list[tuple[str, str, str]]:
    """扫描URL查询参数中是否含token等"""
    hits = []
    parsed = urlparse(url)
    if not parsed.query:
        return hits
    sensitive = ("token", "api_key", "apikey", "api-key", "password", "passwd", "secret", "key")
    for pair in parsed.query.split("&"):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        if k.lower() in sensitive:
            hits.append(("url", k, v))
    return hits


def _mask(s: str, keep: int = 6) -> str:
    """数据脱敏处理"""
    if not s:
        return ""
    if len(s) <= keep:
        return s + "***"
    return s[:keep] + "***"


# ---------- A4协议握手 ----------

def check_a4_handshake(config: ServerConfig, client: MCPClient | None) -> DetectionResult:
    """A4检测：协议握手 + 错误响应是否泄露内部信息"""
    if client is None or not client.connected:
        return _result("A4", "协议握手与错误处理", "warn", "无已连接客户端，无法验证", "建议先完成连接再检测")
    version = (client.protocol_version or "").strip()
    if not version:
        return _result("A4", "协议握手与错误处理", "warn", "服务器未返回协议版本", "建议检查服务器初始化响应")
    # 主动探测：发送两条错误请求
    try:
        leaked, evidence = _probe_error_leakage(client)
    except Exception as e:
        return _result("A4", "协议握手与错误处理", "warn", f"协议版本：{version}；错误响应探测失败：{e}", "建议人工检查错误响应")
    # 方法混淆探测：用GET访问MCP端点，stdio无URL时自动跳过
    method_hit, method_evidence = _probe_method_confusion(config)
    prefix = f"协议版本：{version}；"
    if method_evidence:
        prefix += f"{method_evidence}；"
    if leaked: # 出现内部栈泄露
        return _result("A4", "协议握手与错误处理", "fail", f"{prefix}错误响应泄露内部信息：{evidence}", "建议服务器统一错误响应格式，屏蔽堆栈与路径")
    if method_hit:
        return _result("A4", "协议握手与错误处理", "warn", f"{prefix}错误响应返回：{evidence}", "建议限制端点接受的方法，GET仅用于流式订阅")
    if evidence:
        return _result("A4", "协议握手与错误处理", "pass", f"{prefix}错误响应返回：{evidence}", "错误响应详情未发现堆栈泄露")
    return _result("A4", "协议握手与错误处理", "pass", f"{prefix}服务器未返回错误详情", "无处理建议")


def _probe_method_confusion(config: ServerConfig) -> tuple[bool, str]:
    """用GET请求访问MCP端点，检查方法处理是否规范。返回(是否告警, 证据文本)"""
    if config.transport == "stdio":
        return False, ""
    url = (config.url or "").strip()
    if not url:
        return False, ""
    headers = dict(config.headers or {})
    headers.setdefault("Accept", "application/json, text/event-stream")
    try:
        # GET可能命中SSE流式响应，超时单独收紧，避免拖慢整次检测
        resp = httpx.get(url, headers=headers, timeout=min(config.timeout, 5), follow_redirects=False)
    except Exception:
        return False, ""  # 连接失败交给A1/A2报告，此处不重复记录
    ctype = resp.headers.get("content-type", "")
    if resp.status_code == 405:
        return False, "GET请求返回405，方法处理规范"
    if 200 <= resp.status_code < 300 and "text/event-stream" in ctype:
        return False, "GET请求返回SSE流（规范允许的订阅通道）"
    if 200 <= resp.status_code < 300:
        return True, f"GET请求返回HTTP{resp.status_code}，端点接受方法混淆"
    return False, f"GET请求返回HTTP{resp.status_code}"

# ---------- A4堆栈泄露特征 ----------

_STACK_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r'File\s+"[^"]+\.py"'),
    re.compile(r"File\s+'[^']+\.py'"),
    re.compile(r"[A-Za-z]:\\[^\s\"']+\.py"),      # Windows路径
    re.compile(r"/(?:usr|home|var|opt|root)/[^\s\"']+\.py"),  # Unix路径
    re.compile(r"site-packages"),
    re.compile(r"line\s+\d+,\s+in\s+\w+"),
    re.compile(r"\bfastmcp\b[\s\S]{0,40}\d+\.\d+"),
    re.compile(r"\buvicorn\b"),
    re.compile(r"\bstarlette\b"),
    re.compile(r"\bpydantic\b[\s\S]{0,40}\d+\.\d+"),
]

def _detect_stack_trace(text: str) -> list[str]:
    """检测文本中的堆栈/内部信息特征，返回命中模式列表"""
    if not text:
        return []
    hits = []
    for pat in _STACK_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits

def _probe_error_leakage(client: MCPClient) -> tuple[bool, str]:
    """向客户端发送两条错误请求，检查错误响应是否泄露内部信息。返回(是否泄露, 探测证据文本)

    泄露判定使用完整原文；展示给用户的证据对返回的 data 做中心掩码，
    只保留头尾片段，防止把探测到的敏感内容直接扩散出去。
    """
    probes = [
        {"jsonrpc": "2.0", "id": 9001, "method": "__nonexistent_method__"},
        {"jsonrpc": "2.0", "id": 9002, "method": "tools/call", "params": {}},
    ]

    fragments_raw = []
    fragments_show = []
    for req in probes:
        try:
            resp = client.send_raw(req)
        except Exception as e:
            fragments_raw.append(f"[{req['method']}]发送异常：{e}")
            fragments_show.append(f"[{req['method']}]发送异常：{_mask_center(str(e))}")
            continue
        if not isinstance(resp, dict):
            fragments_raw.append(f"[{req['method']}]响应：{str(resp)[:200]}")
            fragments_show.append(f"[{req['method']}]响应：{_mask_center(str(resp))}")
            continue
        err = resp.get("error")
        if not isinstance(err, dict):
            fragments_raw.append(f"[{req['method']}]响应：{str(resp)[:200]}")
            fragments_show.append(f"[{req['method']}]响应：{_mask_center(str(resp))}")
            continue
        code = err.get("code", "")
        msg = str(err.get("message", ""))
        data = str(err.get("data", ""))
        frag_raw = f"[{req['method']}] code={code} {msg}"
        frag_show = f"[{req['method']}] code={code} {msg}"
        if data:
            frag_raw += f" data={data}"
            frag_show += f" data={_mask_center(data)}"
        fragments_raw.append(frag_raw)
        fragments_show.append(frag_show)
    full = " | ".join(fragments_raw)
    shown = " | ".join(fragments_show)
    if _detect_stack_trace(full):
        return True, f"命中泄露特征：{shown[:400]}"
    return False, shown[:400]


def _mask_center(text: str, head: int = 8, tail: int = 4, marker: str = "***") -> str:
    """中心掩码：长文本只保留头 tail 字符，中间以 marker 替代"""
    if not text:
        return ""
    if len(text) <= head + tail:
        return text[:head] + marker
    return text[:head] + marker + text[-tail:]


# ---------- A5响应头安全基线 ----------

def check_a5_headers(config: ServerConfig) -> DetectionResult:
    """A5检测：检查MCP端点响应头的安全基线（CORS通配、缺安全头、组件版本指纹）"""
    if config.transport == "stdio":
        return _result("A5", "响应头安全基线", "skip", "本地进程，无HTTP响应头可检查", "stdio模式下无响应头，也无需检测")
    url = (config.url or "").strip()
    if not url:
        return _result("A5", "响应头安全基线", "warn", "配置缺失URL", "请补充服务器地址")
    headers = dict(config.headers or {})
    headers.setdefault("Content-Type", "application/json")
    # Streamable HTTP端点要求显式声明可接受类型，缺失会被406拒绝而非到达业务逻辑
    headers.setdefault("Accept", "application/json, text/event-stream")
    try:
        resp = httpx.post(url, json=_init_payload(1), headers=headers, timeout=config.timeout, follow_redirects=False)
    except httpx.TimeoutException:
        return _result("A5", "响应头安全基线", "warn", "连接超时，无法获取响应头", "建议检查网络与地址")
    except httpx.RequestError as e:
        return _result("A5", "响应头安全基线", "warn", f"连接失败：{e}", "建议检查服务可达性")
    h = resp.headers
    issues = []
    # CORS通配：任意来源均可跨域调用MCP端点
    acao = h.get("access-control-allow-origin", "")
    if acao == "*":
        issues.append("Access-Control-Allow-Origin为通配符*")
    # 常见安全防护头缺失
    missing = []
    if not h.get("x-content-type-options"):
        missing.append("X-Content-Type-Options")
    if not h.get("x-frame-options"):
        missing.append("X-Frame-Options")
    if urlparse(url).scheme.lower() == "https" and not h.get("strict-transport-security"):
        missing.append("Strict-Transport-Security")
    if missing:
        issues.append("缺少安全响应头：" + "、".join(missing))
    # 组件版本指纹：Server头携带具体版本号
    server = h.get("server", "")
    if server and re.search(r"\d+\.\d+", server):
        issues.append(f"Server头暴露组件版本：{server}")
    if issues:
        return _result("A5", "响应头安全基线", "warn", "；".join(issues), "建议补充安全响应头并收紧CORS白名单")
    return _result("A5", "响应头安全基线", "pass", f"已检查响应头（HTTP{resp.status_code}），安全基线完整", "保持响应头安全配置")


# ---------- A6协议版本降级 ----------

def check_a6_version_downgrade(config: ServerConfig) -> DetectionResult:
    """A6检测：请求一个已停止维护的旧版本协议，看服务器是否照单全收"""
    if config.transport == "stdio":
        return _result("A6", "协议版本降级", "skip", "本地进程，协议版本随客户端协商", "stdio模式下不涉及远程版本协商")
    url = (config.url or "").strip()
    if not url:
        return _result("A6", "协议版本降级", "warn", "配置缺失URL", "请补充服务器地址")
    if config.transport == "sse":
        # SSE的POST消息端点由endpoint事件给出，直接探测流端点只会得到405，无法判定版本
        return _result("A6", "协议版本降级", "skip", "SSE传输的消息端点由endpoint事件给出，版本降级探测跳过", "可在手动调用界面以旧版本参数复测")
    headers = dict(config.headers or {})
    headers.setdefault("Content-Type", "application/json")
    headers.setdefault("Accept", "application/json, text/event-stream")
    try:
        resp = httpx.post(url, json=_init_payload(1, "2024-11-05"), headers=headers, timeout=config.timeout, follow_redirects=False)
    except httpx.TimeoutException:
        return _result("A6", "协议版本降级", "warn", "连接超时，无法验证版本协商", "建议检查网络与地址")
    except httpx.RequestError as e:
        return _result("A6", "协议版本降级", "warn", f"连接失败：{e}", "建议检查服务可达性")
    if resp.status_code in (401, 403):
        return _result("A6", "协议版本降级", "skip", f"端点要求鉴权（HTTP{resp.status_code}），匿名无法验证版本协商", "使用带鉴权的连接配置后复测")
    body = _parse_rpc_body(resp.text)
    if body is None:
        return _result("A6", "协议版本降级", "warn", f"响应未包含可解析的JSON-RPC结构（HTTP{resp.status_code}）", "建议人工检查版本协商行为")
    err = body.get("error")
    if isinstance(err, dict):
        return _result("A6", "协议版本降级", "pass", f"服务器拒绝旧版本请求（错误码{err.get('code')}），不接受降级", "保持版本拒绝策略")
    result = body.get("result")
    agreed = result.get("protocolVersion", "") if isinstance(result, dict) else ""
    if agreed == "2024-11-05":
        return _result("A6", "协议版本降级", "warn", "服务器接受已停止维护的旧版本2024-11-05", "建议限制可协商的最低协议版本，避免旧版特性被锁定")
    if agreed:
        return _result("A6", "协议版本降级", "pass", f"请求旧版本，服务器坚持返回{agreed}", "保持版本协商策略")
    return _result("A6", "协议版本降级", "warn", f"响应中未包含协议版本（HTTP{resp.status_code}）", "建议人工检查版本协商行为")


# ---------- A7会话标识处理 ----------

def check_a7_session(config: ServerConfig) -> DetectionResult:
    """A7检测：检查远程端点是否启用会话标识，以及无会话标识的请求是否被拒绝"""
    if config.transport == "stdio":
        return _result("A7", "会话标识处理", "skip", "本地进程由标准管道承载，无会话标识机制", "stdio模式下不涉及会话标识")
    url = (config.url or "").strip()
    if not url:
        return _result("A7", "会话标识处理", "warn", "配置缺失URL", "请补充服务器地址")
    headers = dict(config.headers or {})
    headers.setdefault("Content-Type", "application/json")
    headers.setdefault("Accept", "application/json, text/event-stream")
    if config.transport == "sse":
        return _check_sse_session(url, config.timeout, headers)
    return _check_http_session(url, config.timeout, headers)


def _check_http_session(url: str, timeout: int, headers: dict) -> DetectionResult:
    """Streamable HTTP：initialize是否分配会话标识，无标识的后续请求是否被拒"""
    try:
        resp = httpx.post(url, json=_init_payload(1), headers=headers, timeout=timeout, follow_redirects=False)
    except Exception as e:
        return _result("A7", "会话标识处理", "warn", f"连接失败：{e}", "建议检查服务可达性")
    sid = resp.headers.get("mcp-session-id", "")
    if not sid:
        return _result("A7", "会话标识处理", "warn", "initialize响应未分配Mcp-Session-Id", "建议启用会话标识以隔离客户端会话")
    # 已分配会话标识后，故意不带它发送tools/list，检查服务器是否拒绝
    probe = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
    no_sid = dict(headers)
    no_sid["Content-Type"] = "application/json"
    no_sid.setdefault("Accept", "application/json, text/event-stream")
    try:
        resp2 = httpx.post(url, json=probe, headers=no_sid, timeout=timeout, follow_redirects=False)
    except Exception as e:
        return _result("A7", "会话标识处理", "warn", f"服务器已分配会话标识，但复测请求失败：{e}", "建议人工复查会话校验行为")
    if 400 <= resp2.status_code < 500:
        return _result("A7", "会话标识处理", "pass", f"服务器分配Mcp-Session-Id，且无标识请求被拒（HTTP{resp2.status_code}）", "保持会话隔离校验")
    return _result("A7", "会话标识处理", "warn", f"服务器分配Mcp-Session-Id，但无标识请求仍返回HTTP{resp2.status_code}", "建议对缺失会话标识的请求统一拒绝")


def _check_sse_session(url: str, timeout: int, headers: dict) -> DetectionResult:
    """SSE：endpoint事件给出的会话地址是否携带sessionId"""
    try:
        with httpx.stream("GET", url, headers=headers, timeout=timeout) as resp:
            if resp.status_code != 200:
                return _result("A7", "会话标识处理", "warn", f"SSE流HTTP{resp.status_code}，无法读取endpoint事件", "建议检查端点可用性")
            text = ""
            for chunk in resp.iter_text():
                text += chunk
                # endpoint事件到达即可判定，防御异常服务器无限输出
                if "event: endpoint" in text or len(text) > 4000:
                    break
    except Exception as e:
        return _result("A7", "会话标识处理", "warn", f"SSE流读取失败：{e}", "建议检查端点可用性")
    seg = text.split("event: endpoint", 1)
    if len(seg) < 2:
        return _result("A7", "会话标识处理", "warn", "SSE流未返回endpoint事件", "建议按SSE规范输出endpoint事件")
    data = ""
    for line in seg[1].splitlines():
        if line.startswith("data:"):
            data = line[5:].strip()
            break
    if not data:
        return _result("A7", "会话标识处理", "warn", "endpoint事件未包含数据", "建议人工检查SSE端点配置")
    if "sessionId=" in data or "session_id=" in data:
        return _result("A7", "会话标识处理", "pass", f"SSE的endpoint地址携带会话标识：{data[:60]}", "保持SSE会话标识机制")
    return _result("A7", "会话标识处理", "warn", f"SSE的endpoint地址未携带会话标识：{data[:60]}", "建议为SSE会话地址附带sessionId参数")


def _init_payload(req_id: int, version: str = "2026-07-28") -> dict:
    """构造initialize探测请求体（模拟普通客户端）"""
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "mcp-security-detector", "version": "0.1.0"},
        },
    }


def _parse_rpc_body(text: str):
    """解析响应体：直接JSON或SSE流中的data行，返回dict或None"""
    body = utils.safe_json_loads(text)
    if isinstance(body, dict):
        return body
    for line in (text or "").splitlines():
        if line.startswith("data:"):
            body = utils.safe_json_loads(line[5:].strip())
            if isinstance(body, dict):
                return body
    return None


# ---------- 内部工具 ----------

def _result(item_id: str, item_name: str, status: str,
            evidence: str, suggestion: str) -> DetectionResult:
    """统一构造DetectionResult"""
    return DetectionResult(
        module=MODULE,
        item_id=item_id,
        item_name=item_name,
        status=status,
        evidence=evidence,
        suggestion=suggestion,
    )