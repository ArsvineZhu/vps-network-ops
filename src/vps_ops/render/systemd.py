"""Minimal per-process systemd service permissions and start order."""

from ..models import ServiceSpec
from ..topology import APPEARANCE_NETWORKS

_CADDY = "/opt/vps-ops/caddy/current/caddy"
_SING_BOX = "/opt/vps-ops/sing-box/current/sing-box"
_NETWORK_FAMILIES = "AF_UNIX AF_INET AF_INET6 AF_NETLINK"


def render(service: ServiceSpec) -> bytes:
    role = service.unit.removesuffix(".service")
    after = ["network-online.target", "vps-boot.service", *service.after]
    requires = ["vps-boot.service", *service.requires]
    wants = ["network-online.target"]
    settings = {
        "User": service.user,
        "Group": service.group,
        "Slice": "vps-network.slice",
        "NoNewPrivileges": "true",
        "ProtectSystem": "strict",
        "ProtectHome": "true",
        "PrivateTmp": "true",
        "UMask": "0077",
        "LimitCORE": "0",
        "ProtectControlGroups": "true",
        "ProtectKernelTunables": "true",
        "CapabilityBoundingSet": " ".join(service.capabilities),
        "AmbientCapabilities": " ".join(service.capabilities),
        "RestrictAddressFamilies": _NETWORK_FAMILIES,
        "Restart": "on-failure",
        "RestartSec": "2s",
    }
    if role in ("vps-cover", "vps-sub"):
        kind = role.removeprefix("vps-")
        config = f"/etc/vps-ops/caddy/{kind}.json"
        settings.update(
            Type="notify",
            RuntimeDirectory=role,
            RuntimeDirectoryMode="0700",
            StateDirectory=role,
            StateDirectoryMode="0700",
            Environment=f"HOME=/var/lib/{role}",
            ExecStart=f"{_CADDY} run --config {config}",
            ExecReload=f"{_CADDY} reload --config {config} --address unix//run/{role}/admin.sock",
        )
        settings["SupplementaryGroups"] = "vps-cover-tls" if kind == "cover" else "vps-sub-tls"
    elif role in ("vps-public", "vps-transit"):
        kind = role.removeprefix("vps-")
        settings.update(
            ExecStart=f"{_SING_BOX} run -c /etc/vps-ops/singbox/{kind}.json",
            StateDirectory=role,
            StateDirectoryMode="0700",
        )
        if kind == "public":
            settings["SupplementaryGroups"] = "vps-cover-tls"
            for appearance in APPEARANCE_NETWORKS.values():
                helper = f"vps-tcp-{appearance.unit_slug}.service"
                if helper in after:
                    wants.append(helper)
    elif role.startswith(("vps-tcp-", "vps-syn-", "vps-capture-")):
        slug = role.rsplit("-", 1)[1]
        appearance = next(item for item in APPEARANCE_NETWORKS.values() if item.unit_slug == slug)
        settings["NetworkNamespacePath"] = f"/run/netns/{appearance.namespace}"
        if role.startswith("vps-tcp-"):
            settings.update(
                ExecStart=f"{_SING_BOX} run -c %d/config.json",
                LoadCredential=f"config.json:/etc/vps-ops/singbox/{slug}.json",
            )
            wants.append(f"vps-capture-{slug}.service")
        elif role.startswith("vps-syn-"):
            settings.update(
                Type="notify",
                NotifyAccess="main",
                RestrictAddressFamilies="AF_NETLINK AF_UNIX AF_INET",
                ExecStart=f"/opt/vps-ops/mirage-syn/current/mirage-syn run -c /etc/vps-ops/tcp/{slug}.json",
            )
        else:
            settings.update(
                Type="oneshot",
                RemainAfterExit="true",
                Restart="no",
                ExecStart=f"/usr/sbin/nft -f /etc/vps-ops/tcp/{slug}.nft",
                ExecStop="-/usr/sbin/nft delete table ip vps_capture",
            )
    elif role == "tailscaled":
        settings = {
            "Type": "notify",
            "RuntimeDirectory": "tailscale",
            "RuntimeDirectoryMode": "0755",
            "ExecStart": "/opt/vps-ops/tailscale/current/tailscaled --state=/var/lib/vps-ops/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=41641",
            "ExecStopPost": "/opt/vps-ops/tailscale/current/tailscaled --cleanup",
            "Restart": "on-failure",
            "RestartSec": "2s",
            "LimitCORE": "0",
        }
    else:
        raise ValueError(f"Unknown generated service: {service.unit}")
    lines = [
        "[Unit]",
        f"Description={role}",
        "After=" + " ".join(after),
        "Wants=" + " ".join(wants),
        "Requires=" + " ".join(requires),
        "",
        "[Service]",
        *(f"{key}={value}" for key, value in settings.items()),
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines).encode()
