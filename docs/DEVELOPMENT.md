# 构建与检查

控制端用 Linux 或 WSL、uv 管理的 Python 3.14、Go 1.27.4 和 Node.js。目标辅助程序独立兼容 Python 3.12，安装时只复制 zipapp。

```sh
uv sync --locked --python 3.14
npm ci
make check
```

只修改 Python 时，可执行 `uv run ruff check src tests`、`uv run basedpyright` 和相关 `uv run pytest` 用例。SYN 处理器在 `system/tcpfp/mirage-syn` 用 `go test ./...` 验证。部署安装包用 `uv build --wheel` 构建。

真实网络检查使用专用虚拟机。在 `tests/vm/inventory.yaml` 中配置测试节点，每个节点明确声明 `purpose: integration-test`。为测试机配置单独的 SSH 密钥、工作区和证书；先验证 300 秒回滚，再验证协议及失败路径。

```sh
uv run pytest tests/integration --inventory tests/vm/inventory.yaml
```

固定 sing-box 的字段验证见[上游配置检查](superpowers/evidence/checks/check-core-configs.py)。正式协议测试应在证书、cover 和真实监听可用后执行。
