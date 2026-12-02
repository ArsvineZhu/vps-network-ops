# 源码索引

| 文件或目录                                   | 职责                                   |
| -------------------------------------------- | -------------------------------------- |
| `src/vps_ops/cli.py`                         | 控制端命令和设备操作                   |
| `src/vps_ops/fleet.py`、`workspace.py`       | IPv4-only 清单、端口、设备凭据与 Vault |
| `src/vps_ops/bundle.py`                      | Mihomo、Xray、Caddy、规则和发布目录    |
| `src/vps_ops/clients.py`、`shadowrocket.py`  | 客户端节点与订阅                       |
| `src/vps_ops/firewall.py`                    | 服务器 nftables、UDP 端口池和设备撤销  |
| `src/vps_ops/syn.py`                         | 带设备标记的初始 IPv4 SYN 处理         |
| `src/vps_ops/openvpn.py`                     | 原包出口的设备 PKI、配置与转发规则     |
| `src/vps_ops/manifest.py`                    | 发布清单类型、合法性与文件完整性校验   |
| `src/vps_ops/deployment.py`、`panel.py`      | 本机发布、面板模板、启用确认和回滚     |
| `src/vps_ops/rescue.py`                      | 独立 GOST QUIC 和救援 OpenSSH          |
| `src/vps_ops/rules.py`                       | 规则快照下载、校验和加载               |
| `src/vps_ops/artifacts.py`、`runtime.py`     | 校验官方制品、组装和安装私有运行时     |
| `src/vps_ops/node_package.py`、`node_cli.py` | Python 3.12 节点应用器                 |
| `tests/lab/`                                 | 仅面向隔离命名空间和 QEMU 实例的验收   |
