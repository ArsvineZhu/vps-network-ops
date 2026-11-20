"""Human reports and explicit public projections; secret models are never dumped."""

import json

from .models import DevicePublic, OperationResult, Principal, ValidationIssue

PUBLIC_MODELS = (DevicePublic, OperationResult, Principal, ValidationIssue)


def public_data(value):
    if isinstance(value, PUBLIC_MODELS):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(key): public_data(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [public_data(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError("Only explicit public projections may be printed")


def emit(value, *, json_output=False):
    data = public_data(value)
    if json_output:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    if isinstance(value, OperationResult):
        status = {
            "applied": "已生效",
            "persisted_pending": "待生效",
            "rolled_back": "已回滚",
            "failed_closed": "已关闭受保护路径",
            "busy": "操作进行中",
            "pending_external": "等待外部授权或客户端验证",
        }[value.status]
        print(f"{value.node_id} · {status}")
        print(value.message)
        if value.generation:
            print("发布 " + value.generation[:12])
        for check in value.checks:
            label = {"pass": "通过", "fail": "失败", "pending": "等待", "skip": "跳过"}[
                check.status
            ]
            print(f"  [{label}] {check.name} · {check.detail}")
        return
    if isinstance(value, (list, tuple)) and all(
        isinstance(item, OperationResult) for item in value
    ):
        for item in value:
            emit(item)
        return

    def lines(item, depth=0):
        prefix = "  " * depth
        if isinstance(item, dict):
            for key, value in item.items():
                if isinstance(value, (dict, list)):
                    print(prefix + str(key) + ":")
                    lines(value, depth + 1)
                else:
                    print(prefix + str(key) + ": " + str(value))
        elif isinstance(item, list):
            for value in item:
                lines(value, depth)
                if isinstance(value, dict):
                    print()
        else:
            print(prefix + str(item))

    lines(data)


def exit_code(result: OperationResult) -> int:
    return {
        "applied": 0,
        "persisted_pending": 4,
        "rolled_back": 3,
        "failed_closed": 3,
        "busy": 5,
        "pending_external": 4,
    }[result.status]
