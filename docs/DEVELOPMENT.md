# 开发与验收

```sh
uv sync --locked
uv run --no-sync ruff check src tests
uv run --no-sync ruff format --check src tests
uv run --no-sync basedpyright
uv run --no-sync pytest
go -C dataplane test ./...
npm ci
npm run lint
```

Go 的包级基准测量 IPv6 SYN 改写的耗时与分配。运行 `go -C dataplane test -bench Rewrite -benchmem ./internal/syn`。它衡量包处理函数，Linux 队列和代理转发分别做隔离验收。

在具备 NFQUEUE 的 Linux 上运行实际队列实验。测试创建独立的网络命名空间和 veth，抓取接收端的 IPv4 与 IPv6 SYN，核对报文和校验和，再传输 TCP 数据并停用队列检验阻断。

```sh
mkdir -p build
CGO_ENABLED=0 go -C dataplane build -trimpath -o ../build/vps-hop-syn ./cmd/vps-hop-syn
sudo env PYTHONPATH="$PWD/src" .venv/bin/python tests/lab/ipv6_appearance.py verify build/vps-hop-syn
```

构建完整制品和部署验收时使用 [部署指南](DEPLOYMENT.md)。许可证和摘要锁随第三方规则和运行时制品维护。
