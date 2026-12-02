# 构建与隔离验收

## 本地开发

控制端使用 Python 3.14。安装锁定的开发与实验依赖后，VS Code 使用项目的 `.venv`。Windows PowerShell 和 Linux 可直接执行这些命令。

```sh
uv sync --locked --group lab
uv run --no-sync ruff check src tests
uv run --no-sync ruff format --check src tests
uv run --no-sync basedpyright
uv run --no-sync pytest
uv build --wheel --out-dir build
uv run --locked vps-ops package-node --output build/vps-ops-node.pyz
uv run --no-project --python 3.12 python -IS build/vps-ops-node.pyz --help
```

在 Linux 或 WSL 中运行 `make check`，执行 Python 检查、构建 Wheel，并用 Python 3.12 隔离启动节点 zipapp。`make check-python` 和 `make check-node` 可单独运行。修改 Shell 脚本后用 `make check-shell`。编辑 Markdown、JSON 或 YAML 时，用 Node 24 执行 `npm ci` 和 `npm run lint`。规则资产按上游摘要校验，由规则快照流程维护。

BasedPyright 按 Linux 运行环境分析源码和实验脚本。生产代码 `src/vps_ops` 使用严格模式，`tests` 使用标准模式。读取外部配置和服务响应时，先验证项目实际消费的字段，再交给业务逻辑。

## 按需诊断

工具支持传入路径来缩小检查范围。自动化可读取原生 JSON 或 JUnit 输出，退出码用于判断命令是否通过。

```sh
uv run --locked ruff check --output-format json src/vps_ops
uv run --locked --group lab basedpyright --outputjson src/vps_ops
uv run --locked pytest --collect-only -q
uv run --locked pytest -x --tb=short --junitxml=build/pytest.xml
```

ShellCheck 的 `--format=json1` 输出带规则和位置的 JSON。Prettier 用 `npm exec -- prettier --list-different <路径>` 列出需要格式化的文件。

## 隔离网络与 VM

核心行为验收使用 Linux 或 WSL 中的两个网络命名空间。准备 Mihomo v1.19.34、Xray v26.10.21 和 Caddy v2.11.9 的校验版制品。给出 3X-UI v3.11.0 的私有解包目录，测试程序在其中创建自己的数据库和认证并经回环 API 应用模板。

```sh
sudo env PYTHONPATH=src .venv/bin/python tests/lab/acceptance.py \
  --mihomo "$MIHOMO" --xray "$XRAY" --caddy "$CADDY" \
  --panel "$PANEL_DIRECTORY" --output /tmp/vps-ops-netns
```

添加 `--applications` 会在隔离 TUN 上运行 DNS 劫持到自控 DoH、证书验证的 HTTP/3 请求，以及 WebRTC 音视频和 DataChannel。添加 `--hysteria "$HYSTERIA"` 可用官方 HY2 接收相同的节点凭据和 UDP 端口池。

`--transport-only` 使用隔离网络测试 HY2 主端口、RAW、XHTTP 和 TLS 订阅。它只启动代理进程和收发探针。

TCP 出站实验需要 iproute2、nftables、`libnetfilter-queue1`，以及支持 NFQUEUE 和 netem 的 Linux 内核。它在双向延迟下捕获 Xray 连接的 SYN 和重传，校验 TCP 选项及校验和，并比较 TLS 数据传输、`TCP_INFO` 和队列停用前后的连接行为。

```sh
sudo env PYTHONPATH=src .venv/bin/python tests/lab/egress.py \
  --xray "$XRAY" --output /tmp/vps-ops-netns
```

OpenVPN 原始报文实验需要 OpenVPN、iproute2、nftables、tcpdump 和内核 TUN 支持。指定一个尚未创建的输出目录。实验通过控制端生成客户端配置，在隔离链路上比对 NAT 前后的 SYN，检查 IPv4 TCP/UDP、IPv6 拒绝和设备撤销。

```sh
sudo env PYTHONPATH=src .venv/bin/python tests/lab/packet_path.py \
  --output /tmp/vps-ops-openvpn
```

Ubuntu 24.04 QEMU 使用 `tests/lab/start-vm.sh` 创建新镜像层、独立测试密钥及受限用户网络。SSH 只映射本机环回。使用 `tests/lab/vm-check.sh` 装载已验证的制品，测试 3X-UI 设置、应用确认、独立定时回滚、重启后的防火墙和管理 SSH。它要求目标主机名为 `vps-ops-isolated`，且只使用提供的测试密钥和 known_hosts。

`tests/lab/vm-check.sh LAB SSH_PORT PANEL_CACHE RUNTIME CONTROLLER_PYTHON check` 验证离线运行时安装、两个 HY2 后端的发布前检查和端口冲突。此模式保留 VM 原有规则和发行版状态。

在同类型的隔离 VM 上，`tests/lab/rescue-check.sh LAB SSH_PORT UDP_PORT GOST CONTROLLER_PYTHON` 生成测试凭据并安装救援服务。客户端位于 VM 内独立网络命名空间，通过 veth 发送 UDP，验收新的 SSH 登录、缺少客户端证书和错误主机公钥。脚本从该 VM 的串口控制台取得管理 SSH 公钥。
