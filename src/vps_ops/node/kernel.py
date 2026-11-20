"""Apply the release's exclusively owned Linux resources."""

import base64
import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path

from ..files import atomic_write

ROOT = Path("/var/lib/vps-ops")
OPT = Path("/opt/vps-ops")
ETC = Path("/etc/vps-ops")
SUBSCRIPTIONS = Path("/srv/vps-subscriptions")
SSHD = Path("/etc/ssh/sshd_config.d/00-vps-ops.conf")
ADMIN_KEYS = Path("/home/vps-admin/.ssh/authorized_keys")
SSH_POLICY = b"""PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
"""
GROUPS = {
    "root",
    "vps-proxy",
    "vps-transit",
    "vps-cover",
    "vps-sub",
    "vps-syn",
    "vps-acme",
    "vps-tcp-win",
    "vps-tcp-apple",
    "vps-cover-tls",
    "vps-sub-tls",
}
TABLES = {("inet", "vps_guard"), ("inet", "vps_tproxy"), ("ip", "vps_nat"), ("ip6", "vps_nat")}
SECURITY_TABLE = ("inet", "vps_security")
VERSIONS = {
    "sing-box": ("sing-box",),
    "caddy": ("caddy",),
    "acme.sh": ("acme.sh",),
    "tailscale": ("tailscale", "tailscaled"),
    "restic": ("restic",),
    "mirage-syn": ("mirage-syn",),
}
SERVICE_ORDER = (
    "vps-cover.service",
    "vps-syn-win.service",
    "vps-syn-apple.service",
    "vps-capture-win.service",
    "vps-capture-apple.service",
    "vps-tcp-win.service",
    "vps-tcp-apple.service",
    "vps-public.service",
    "vps-transit.service",
    "vps-sub.service",
    "tailscaled.service",
    "vps-backup.timer",
)
UNITS = set(SERVICE_ORDER) | {"vps-backup.service"}
PROTECTED = (
    "vps-public.service",
    "vps-transit.service",
    "vps-tcp-win.service",
    "vps-tcp-apple.service",
)
NAMESPACES = {"vps-win": ("vp-win0", "10.89.1", 0), "vps-apple": ("vp-apl0", "10.89.2", 1)}
WG_NAME = r"wg-clients|wg-eg([1-9]|[12][0-9]|3[0-2])"
ROUTE_TABLES = {10000, *range(10101, 10133)}
RULE_PRIORITIES = {1000, *range(1101, 1133), *range(2002, 2255), *range(3002, 3255)}


def run(arguments, *, data=None, check=True, timeout=30, env=None):
    program = Path(arguments[0]).name
    action = str(arguments[1]) if len(arguments) > 1 else ""
    if program == "systemctl" and str(arguments[-1]) in UNITS | {
        "ssh.service",
        "vps-recover.timer",
    }:
        action += f" {arguments[-1]}"
    try:
        result = subprocess.run(
            list(arguments), input=data, capture_output=True, text=True, timeout=timeout, env=env
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{program} {action} timed out") from None
    if check and result.returncode:
        # Sing-box and Caddy can emit rejected configuration containing credentials.
        raise RuntimeError(f"{program} {action} failed ({result.returncode})")
    return result


def binary(component, version, executable=None):
    if (
        component not in VERSIONS
        or not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,127}", version)
        or version in {".", ".."}
    ):
        raise ValueError("Invalid artifact selection")
    executable = executable or VERSIONS[component][0]
    if executable not in VERSIONS[component]:
        raise ValueError("Unexpected artifact executable")
    return OPT / component / version / executable


def prepare_binaries(versions):
    for component, version in versions.items():
        for executable in VERSIONS.get(component, ("",)):
            path = binary(component, version, executable)
            if not path.is_file() or path.is_symlink() or not os.access(path, os.X_OK):
                raise ValueError(f"Selected {component} artifact is missing or not executable")


def select_binaries(versions, previous):
    for component in previous.keys() - versions.keys():
        link = OPT / component / "current"
        if link.is_symlink():
            link.unlink()
    for component, version in versions.items():
        link = OPT / component / "current"
        replace_link(link, version)


def replace_link(link, target):
    link.parent.mkdir(parents=True, exist_ok=True)
    replacement = link.with_name(link.name + ".new")
    replacement.unlink(missing_ok=True)
    replacement.symlink_to(target)
    replacement.replace(link)


def set_owner(path, group):
    import grp

    os.chown(path, 0, grp.getgrnam(group).gr_gid)


def administrator_keys(keys):
    if not isinstance(keys, list) or not keys or len(set(keys)) != len(keys):
        raise ValueError("Administrator keys must be a nonempty unique list")
    for key in keys:
        if not isinstance(key, str) or "\n" in key or "\r" in key:
            raise ValueError("Administrator keys must each occupy a single line")
        fields = key.split(maxsplit=2)
        if len(fields) < 2 or not fields[0].startswith(("ssh-", "ecdsa-", "sk-")):
            raise ValueError("Expected an OpenSSH administrator public key")
        algorithm = fields[0].encode("ascii")
        decoded = base64.b64decode(fields[1], validate=True)
        if not decoded.startswith(len(algorithm).to_bytes(4, "big") + algorithm):
            raise ValueError("Administrator public key type does not match its data")
    return ("\n".join(keys) + "\n").encode()


def configure_admin_keys(content):
    import pwd

    if any(parent.is_symlink() for parent in ADMIN_KEYS.parents):
        raise ValueError("Administrator key location must be confined")
    if content is None:
        ADMIN_KEYS.unlink(missing_ok=True)
        return
    account = pwd.getpwnam("vps-admin")
    atomic_write(ADMIN_KEYS, content)
    os.chown(ADMIN_KEYS, account.pw_uid, account.pw_gid)


def configure_ssh(policy, controller_ip="127.0.0.1"):
    if policy is None:
        SSHD.unlink(missing_ok=True)
    else:
        atomic_write(SSHD, policy, 0o644)
    validate_ssh(controller_ip, hardened=policy == SSH_POLICY)
    # The systemd socket, when present, remains under the cloud distribution's control.
    if active("ssh.service"):
        run(["systemctl", "reload", "ssh.service"])


def validate_ssh(controller_ip, *, hardened=False):
    address = ipaddress.ip_address(controller_ip)
    run(["/usr/sbin/sshd", "-t"])
    settings = run(
        ["/usr/sbin/sshd", "-T", "-C", f"user=vps-admin,host=localhost,addr={address}"]
    ).stdout
    if hardened:
        policy = {line.lower() for line in SSH_POLICY.decode().splitlines()}
        if not policy.issubset(settings.splitlines()):
            raise RuntimeError(
                "Effective SSH configuration does not implement the management policy"
            )


def wireguard_ini(model, *, kernel_only=False):
    allowed = {
        "Interface": {"PrivateKey", "Address", "ListenPort", "MTU", "Table"},
        "Peer": {"PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"},
    }
    if set(model) != {"Interface", "Peer"} or not isinstance(model["Peer"], list):
        raise ValueError("Invalid WireGuard model")
    lines = []
    for section, rows in (("Interface", [model["Interface"]]), ("Peer", model["Peer"])):
        for row in rows:
            if not set(row) <= allowed[section]:
                raise ValueError("Unsupported WireGuard field")
            lines.append(f"[{section}]")
            for key, value in row.items():
                if (
                    key in {"PrivateKey", "PublicKey", "PresharedKey"}
                    and len(base64.b64decode(value, validate=True)) != 32
                ):
                    raise ValueError("Invalid WireGuard key")
                if key in {"Address", "AllowedIPs"}:
                    for item in value:
                        ipaddress.ip_network(item, strict=False)
                rendered = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
                if "\n" in rendered or "\r" in rendered:
                    raise ValueError("WireGuard fields cannot contain line breaks")
                if not kernel_only or key not in {"Address", "MTU", "Table"}:
                    lines.append(f"{key} = {rendered}")
            lines.append("")
    return "\n".join(lines).encode()


def owned_tables():
    entries = json.loads(run(["nft", "-j", "list", "tables"]).stdout)["nftables"]
    return {(row["table"]["family"], row["table"]["name"]) for row in entries if "table" in row}


def nft_documents(files):
    documents = {}
    for filename, name in (
        ("network/guard.nft", ("inet", "vps_guard")),
        ("network/tproxy.nft", ("inet", "vps_tproxy")),
        ("network/nat4.nft", ("ip", "vps_nat")),
        ("network/nat6.nft", ("ip6", "vps_nat")),
    ):
        if filename not in files:
            continue
        document = files[filename].decode()
        header = re.match(r"\s*table (inet|ip|ip6) (vps_[a-z0-9_]+)\s*\{", document)
        if not header or header.groups() != name:
            raise ValueError("Unexpected nftables table owner")
        if re.search(
            r"^\s*(include|add|delete|flush|destroy|insert|replace|rename|reset)\b", document, re.M
        ):
            raise ValueError("Unexpected statement in owned nftables table")
        depth = 1
        for index, character in enumerate(document[header.end() :], header.end()):
            depth += (character == "{") - (character == "}")
            if depth == 0:
                if document[index + 1 :].strip():
                    raise ValueError("Only one owned nftables table is allowed per artifact")
                break
        if depth != 0:
            raise ValueError("Incomplete nftables table")
        documents[name] = document
    return documents


def replace_tables(documents, allowed, *, validate=False):
    if not documents.keys() <= allowed:
        raise ValueError("Attempted nftables change outside owned tables")
    existing = owned_tables() & allowed
    batch = [f"delete table {family} {name}" for family, name in sorted(existing)]
    batch.extend(documents.values())
    if batch:
        argv = ["nft", "-c", "-f", "-"] if validate else ["nft", "-f", "-"]
        run(argv, data="\n".join(batch) + "\n")


def enforce_security(ledger, *, sources=(), block_native=False):
    cidrs = {ipaddress.ip_network(value) for value in sources}
    for event in ledger["events"]:
        if event["kind"] == "device":
            cidrs.update(ipaddress.ip_network(source) for source in event["source_cidrs"])
    rules = []
    for version, family in ((4, "ip"), (6, "ip6")):
        matching = sorted(str(cidr) for cidr in cidrs if cidr.version == version)
        if matching:
            values = ", ".join(matching)
            rules.append(
                f'iifname {{ "wg-clients", "tailscale0" }} {family} saddr {{ {values} }} counter drop'
            )
    chains = []
    for hook in ("input", "forward"):
        entries = list(rules)
        if block_native:
            interfaces = 'iifname { "wg-clients", "tailscale0" }'
            entries.append(
                f"  {interfaces} counter drop"
                if hook == "forward"
                else f"  {interfaces} meta mark & 0xff000000 == 0x01000000 counter drop"
            )
        chains.append(
            f" chain {hook} {{ type filter hook {hook} priority -20; policy accept;\n"
            + "\n".join(entries)
            + "\n }"
        )
    replace_tables(
        {SECURITY_TABLE: "table inet vps_security {\n" + "\n".join(chains) + "\n}\n"},
        {SECURITY_TABLE},
    )


def validate_routes(plan, files):
    if not set(plan) <= {
        "nft_tables",
        "routes",
        "rules",
        "interfaces",
        "relay_snat",
        "native_dns_source_cidrs",
        "commercial_source_cidrs",
        "namespaces",
    }:
        raise ValueError("Unknown route plan structure")
    if not set(plan.get("namespaces", [])) <= NAMESPACES.keys():
        raise ValueError("Unowned network namespace")
    for route in plan["routes"]:
        if (
            route["table"] not in ROUTE_TABLES
            or route["kind"] not in {"unicast", "local", "unreachable"}
            or route["family"] not in (4, 6)
        ):
            raise ValueError("Unowned routing resource")
        if route["destination"] != "default":
            ipaddress.ip_network(route["destination"])
        for address in (route.get("gateway"), route.get("preferred_source")):
            if address:
                ipaddress.ip_address(address)
        if route.get("device") and not re.fullmatch(f"lo|{WG_NAME}", route["device"]):
            raise ValueError("Unowned route interface")
    for rule in plan["rules"]:
        if (
            rule["priority"] not in RULE_PRIORITIES
            or rule["table"] not in ROUTE_TABLES
            or rule["family"] not in (4, 6)
        ):
            raise ValueError("Unowned rule resource")
        if rule.get("source_cidr"):
            ipaddress.ip_network(rule["source_cidr"])
        if rule.get("fwmark") is not None and (rule["table"], rule["fwmark"], rule["fwmask"]) != (
            10000,
            0x01000000,
            0xFF000000,
        ):
            raise ValueError("Unowned rule mark")
    for interface in plan["interfaces"]:
        name = interface["name"]
        if not re.fullmatch(WG_NAME, name) or interface["kind"] != "wireguard":
            raise ValueError("Unowned interface")
        expected = (
            "wireguard/clients-model.json"
            if name == "wg-clients"
            else f"wireguard/{name}-model.json"
        )
        if interface["configuration_artifact"] != expected or expected not in files:
            raise ValueError("Missing owned WireGuard configuration")
        for address in interface["addresses"]:
            ipaddress.ip_interface(address)


def _namespaces(new, old, *, boot):
    for namespace in sorted(old - new):
        host, _, _ = NAMESPACES[namespace]
        run(["ip", "link", "delete", host], check=False)
        run(["ip", "netns", "delete", namespace], check=False)
    for namespace in sorted(new):
        host, subnet, timestamps = NAMESPACES[namespace]
        if not Path("/run/netns", namespace).exists():
            run(["ip", "netns", "add", namespace])
        if run(["ip", "link", "show", "dev", host], check=False).returncode:
            run(
                [
                    "ip",
                    "link",
                    "add",
                    host,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    "eth0",
                    "netns",
                    namespace,
                ]
            )
        run(["ip", "address", "replace", f"{subnet}.1/30", "dev", host])
        run(["ip", "link", "set", host, "up"])
        prefix = ["ip", "netns", "exec", namespace]
        run([*prefix, "ip", "address", "replace", f"{subnet}.2/30", "dev", "eth0"])
        run([*prefix, "ip", "link", "set", "eth0", "up"])
        run([*prefix, "ip", "link", "set", "lo", "up"])
        run([*prefix, "ip", "route", "replace", "default", "via", f"{subnet}.1", "dev", "eth0"])
        if boot or namespace not in old:
            run([*prefix, "sysctl", "-q", "-w", f"net.ipv4.tcp_timestamps={timestamps}"])


def _wireguard(plan, old, files):
    name = plan["name"]
    if run(["ip", "link", "show", "dev", name], check=False).returncode:
        run(["ip", "link", "add", "dev", name, "type", "wireguard"])
    for address in set(old.get("addresses", [])) - set(plan["addresses"]):
        run(["ip", "address", "del", address, "dev", name], check=False)
    for address in plan["addresses"]:
        run(["ip", "address", "replace", address, "dev", name])
    config = wireguard_ini(json.loads(files[plan["configuration_artifact"]]), kernel_only=True)
    fd = os.memfd_create("vps-wireguard", os.MFD_CLOEXEC)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(config)
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            process = subprocess.run(
                ["wg", "syncconf", name, f"/proc/self/fd/{fd}"],
                pass_fds=(fd,),
                capture_output=True,
                timeout=15,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError("Kernel WireGuard synchronization timed out") from None
        if process.returncode:
            raise RuntimeError("Kernel WireGuard synchronization failed")
    finally:
        os.close(fd)
    run(["ip", "link", "set", "dev", name, "mtu", str(plan["mtu"]), "up"])


def _rule_args(rule):
    selectors = []
    if rule.get("source_cidr"):
        selectors.extend(["from", rule["source_cidr"]])
    if rule.get("fwmark") is not None:
        selectors.extend(["fwmark", f"{rule['fwmark']:#x}/{rule['fwmask']:#x}"])
    return [*selectors, "pref", str(rule["priority"]), "table", str(rule["table"])]


def _route_args(route):
    args = [] if route["kind"] == "unicast" else [route["kind"]]
    args.extend(
        [route["destination"], "table", str(route["table"]), "metric", str(route["metric"])]
    )
    for field, selector in (("device", "dev"), ("gateway", "via"), ("preferred_source", "src")):
        if route.get(field):
            args.extend([selector, route[field]])
    return args


def apply_network(files, previous, *, boot=False):
    new = json.loads(files.get("network/routes.json", "{}"))
    old = json.loads(previous.get("network/routes.json", "{}"))
    documents = nft_documents(files)
    replace_tables(documents, set(documents) | nft_documents(previous).keys())
    old_interfaces = {entry["name"]: entry for entry in old.get("interfaces", [])}
    new_interfaces = {entry["name"]: entry for entry in new.get("interfaces", [])}
    _namespaces(set(new.get("namespaces", [])), set(old.get("namespaces", [])), boot=boot)
    for interface in new_interfaces.values():
        _wireguard(interface, old_interfaces.get(interface["name"], {}), files)
    old_rules, new_rules = old.get("rules", []), new.get("rules", [])
    old_routes, new_routes = old.get("routes", []), new.get("routes", [])
    for route in sorted(new_routes, key=lambda entry: entry["kind"] != "unreachable"):
        run(["ip", f"-{route['family']}", "route", "replace", *_route_args(route)])
    for rule in old_rules:
        if rule not in new_rules:
            run(["ip", f"-{rule['family']}", "rule", "del", *_rule_args(rule)], check=False)
    for rule in new_rules:
        run(["ip", f"-{rule['family']}", "rule", "del", *_rule_args(rule)], check=False)
        run(["ip", f"-{rule['family']}", "rule", "add", *_rule_args(rule)])
    replaced = {
        (route["family"], route["table"], route["destination"], route["metric"])
        for route in new_routes
    }
    for route in old_routes:
        if (route["family"], route["table"], route["destination"], route["metric"]) not in replaced:
            run(["ip", f"-{route['family']}", "route", "del", *_route_args(route)], check=False)
    for name in old_interfaces.keys() - new_interfaces.keys():
        run(["ip", "link", "delete", "dev", name], check=False)


def active(unit):
    return run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0


def services(manifest, files):
    result = {unit for entry in manifest["files"] for unit in entry["consumers"]}
    for entry in manifest["files"]:
        if entry["kind"] == "systemd" and Path(entry["target"]).name in SERVICE_ORDER:
            result.add(Path(entry["target"]).name)
    if "singbox/public.json" in files and not json.loads(files["singbox/public.json"]).get(
        "inbounds"
    ):
        result.discard("vps-public.service")
    return result


def clear_conntrack(sources):
    for source in sources:
        family = "ipv6" if ":" in source else "ipv4"
        for direction in ("-s", "-d"):
            run(["conntrack", "-D", "-f", family, direction, source], check=False)


def stop_protected():
    for unit in PROTECTED:
        run(["systemctl", "stop", unit], check=False)


def deactivate_units(units, *, boot=False):
    for unit in reversed(SERVICE_ORDER):
        if unit in units:
            run(["systemctl", "stop", *(["--no-block"] if boot else []), unit], check=False)
            run(["systemctl", "disable", unit], check=False)


def reload_caddy(unit):
    role = unit.removesuffix(".service").removeprefix("vps-")
    run(
        [
            str(binary("caddy", "current")),
            "reload",
            "--force",
            "--address",
            f"unix//run/vps-{role}/admin.sock",
            "--config",
            str(ETC / "caddy" / f"{role}.json"),
        ]
    )


def start_units(units, *, subscription_only=False, boot=False):
    run(["systemctl", "daemon-reload"])
    for unit in SERVICE_ORDER:
        if unit not in units or subscription_only and unit != "vps-sub.service":
            continue
        if subscription_only and active(unit):
            reload_caddy(unit)
            continue
        run(["systemctl", "enable", unit])
        if boot:
            run(["systemctl", "start", "--no-block", unit])
        else:
            run(["systemctl", "restart", unit])
