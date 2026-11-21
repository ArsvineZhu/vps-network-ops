# 源码索引

| 位置                                                   | 职责                                           |
| ------------------------------------------------------ | ---------------------------------------------- |
| `src/vps_ops/cli.py`、`output.py`                      | 命令解析和公开输出                             |
| `src/vps_ops/models.py`、`workspace.py`、`identity.py` | 类型合同、单一 Vault 和授权变更                |
| `src/vps_ops/compile.py`、`render/`                    | 路径编译，生成核心、订阅、网络和服务配置       |
| `src/vps_ops/operations.py`、`transport.py`            | OpenSSH 和 Ansible 部署、激活及确认            |
| `src/vps_ops/probes.py`、`backup.py`                   | 出口探测、诊断、备份和迁机                     |
| `src/vps_ops/node/`                                    | Python 3.12 标准库节点辅助程序                 |
| `ansible/`                                             | 安装系统包、受管账户和版本制品，上传生成的发布 |
| `system/tcpfp/mirage-syn/`                             | 可选的 IPv4 SYN 外观处理器                     |
| `system/tcp-congestion/`                               | 控制公开 TCP 入口监听的拥塞算法                |
| `artifacts.lock.yaml`                                  | 固定版本、架构制品和官方校验依据               |
| `examples/`                                            | 主机、独立出口和两类中转配置                   |
| `tests/`                                               | 合同、发布和明确指定的测试虚拟机               |

重设计的实现范围见[规格](docs/superpowers/specs/2026-11-19-vps-platform-design.md)和[实施计划](docs/superpowers/plans/2026-11-19-vps-platform-implementation.md)。
