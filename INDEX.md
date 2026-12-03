# 源码索引

| 文件或目录                                   | 职责                                          |
| -------------------------------------------- | --------------------------------------------- |
| `src/vps_ops/cli.py`                         | 控制端命令、边缘节点与中转跳板构建            |
| `src/vps_ops/appearance.py`                  | TCP 设备外观策略路由、内核参数与 SYN 选项队列 |
| `src/vps_ops/fleet.py`、`workspace.py`       | 边缘节点清单、端口、设备凭据与 Vault          |
| `src/vps_ops/bundle.py`                      | 边缘节点 Mihomo、Xray、Caddy 与发布目录编译   |
| `src/vps_ops/clients.py`、`shadowrocket.py`  | 边缘节点客户端节点与订阅                      |
| `src/vps_ops/firewall.py`                    | 边缘节点 nftables、UDP 端口池与设备撤销       |
| `src/vps_ops/hop.py`、`hop_routing.py`       | 中转跳板 sing-box、Caddy、防火墙与订阅编译    |
| `src/vps_ops/hop_node.py`                    | 中转跳板节点加固、原子切换、定时回滚与确认    |
| `src/vps_ops/openvpn.py`                     | 原包出口的设备 PKI、配置与转发规则            |
| `src/vps_ops/manifest.py`                    | 边缘发布清单加载与摘要校验                    |
| `src/vps_ops/deployment.py`、`panel.py`      | 边缘节点发布、3X-UI 模板同步、确认与回滚      |
| `src/vps_ops/rescue.py`                      | 独立 GOST QUIC 和救援 OpenSSH                 |
| `src/vps_ops/rules.py`                       | 规则快照下载、校验和加载                      |
| `src/vps_ops/artifacts.py`、`runtime.py`     | 校验官方制品、组装和安装私有运行时            |
| `src/vps_ops/node_package.py`、`node_cli.py` | Python 3.12+ 标准库节点应用器                 |
| `tests/lab/`                                 | 面向隔离命名空间与 QEMU 实例的验收脚本        |
