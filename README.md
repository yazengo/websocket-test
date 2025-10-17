# WebSocket 测试工具

一个用于测试 WebSocket 连接并显示 SSL/TLS 协商信息的 Python 工具。

## 功能特点

- ✅ 测试 WebSocket 连接（支持 ws:// 和 wss://）
- ✅ 显示 SSL/TLS 协议版本信息
- ✅ 显示加密套件详情
- ✅ 显示服务器证书信息
- ✅ 执行 ping/pong 测试验证连接
- ✅ 可配置的连接超时

## 安装

```bash
pip install -r requirements.txt
```

## 使用方法

### 基本用法

```bash
python websocket_test.py wss://echo.websocket.org
```

### 指定超时时间

```bash
python websocket_test.py wss://example.com/ws --timeout 20
```

### 指定等待时间（发送 ping 后等待再关闭）

```bash
python websocket_test.py wss://echo.websocket.org --wait 10
```

### 测试本地 WebSocket 服务

```bash
python websocket_test.py ws://localhost:8080
```

## 命令行参数

- `url`: WebSocket URL（必需，必须以 ws:// 或 wss:// 开头）
- `-t, --timeout`: 连接超时时间（秒），默认为 10 秒
- `-w, --wait`: 发送 ping 后等待关闭的时间（秒），默认为 5 秒

## 输出信息

工具会显示以下信息：

1. **连接状态**: 是否成功连接
2. **Ping 测试**: 显示往返时延（RTT）
3. **SSL/TLS 信息**（针对 wss:// 连接）:
   - 协议版本（如 TLSv1.3）
   - 加密套件名称和强度
   - 压缩方式
   - ALPN/NPN 协议
4. **证书信息**:
   - 主题（Subject）
   - 签发者（Issuer）
   - 有效期
   - 序列号

## 示例输出

```
============================================================
WebSocket Connection Test Results
============================================================

URL: wss://echo.websocket.org
Connected: ✓ Yes
Ping Test: ✓ Successful (RTT: 123.45ms)

⏳ Waiting 5 seconds before closing connection...
⏱️  Wait time elapsed, closing connection.

──────────────────SSL/TLS Information───────────────────

  Protocol Version: TLSv1.3

  Cipher Suite:
    Name: TLS_AES_256_GCM_SHA384
    Protocol: TLSv1.3
    Bits: 256

  Compression: None

  ────────────Certificate Information─────────────

    Subject:
      commonName: echo.websocket.org

    Issuer:
      commonName: Let's Encrypt Authority

    Valid From: 2024-01-01 00:00:00 GMT
    Valid Until: 2024-04-01 00:00:00 GMT

============================================================
```

## 返回值

- `0`: 连接成功
- `1`: 连接失败
- `130`: 用户中断

## 依赖

- Python 3.7+
- websockets 库

## 许可

MIT License

