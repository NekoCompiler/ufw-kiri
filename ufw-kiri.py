#!/usr/bin/env python3
"""ufw-kiri: Manage UFW firewall rules for Kiri container engine on Linux.

Rewritten in Python 3.13+ from chaifeng/ufw-docker for the Kiri runtime.

Why ufw-docker fails on Kiri:
  - Standalone Kiri inserts forwarding rules at the top of `FORWARD` ahead of
    UFW without using Docker's `DOCKER-USER` chain (so UFW's `/etc/ufw/after.rules`
    `DOCKER-USER` block is never reached).
  - Kiri uses `kiri0`/`kiri*` bridges (not `docker0`) and `kiri.service`
    (not `docker.service`), and does not support Docker Swarm.

How ufw-kiri solves it:
  1. Queries Kiri directly via Unix socket HTTP (`/run/kiri/docker.sock`) with
     zero third-party Python dependencies. Kiri implements Docker Engine API
     1.48 (minimum 1.24) and answers unsupported endpoints with
     "Kiri does not support ... yet" instead of partial results.
  2. Persists user route rules via `ufw route allow ...` (so `ufw status` stays
     accurate and familiar).
  3. Compiles UFW forward rules + subnet policy into an isolated nftables table
     (`table inet ufw_kiri`, `hook forward priority 10`) scoped strictly to
     `oifname "kiri*"`, enforcing filtering even when Kiri short-circuits
     `ip filter FORWARD`.

Why priority 10:
  Kiri creates its own `table ip kiri` with a `forward` base chain at
  `priority filter` (= 0), `policy accept`, and `oifname != "kiri*" accept`.
  Netfilter evaluates all base chains of a hook in ascending priority order;
  an accept verdict only ends the *current* base chain, so a later chain can
  still drop the packet. Chains with identical priority have undefined order,
  hence 10 (not 0) is required. See the nftables(8) manpage, "OVERALL
  EVALUATION OF THE RULESET".

Known limitation:
  On Linux Kiri forwards to IPv4 (non-loopback) addresses with nftables rules,
  but relays loopback/IPv6 bindings itself via splice(2); if a host firewall
  blocks forwarding, the daemon relays everything. Relayed traffic arrives on
  INPUT (a local process), not FORWARD, so this shield does not govern it --
  use plain `ufw allow` for those ports.
"""

from __future__ import annotations

import argparse
import difflib
import http.client
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

DEFAULT_KIRI_SOCKET = Path(os.environ.get("KIRI_SOCKET", "/run/kiri/docker.sock"))
STATE_DIR = Path("/etc/ufw-kiri")
CONFIG_FILE = STATE_DIR / "config.json"
NFT_RULES_FILE = STATE_DIR / "rules.nft"
BIN_LOCATION = Path("/usr/local/bin/ufw-kiri")
SYSTEMD_SERVICE_FILE = Path("/etc/systemd/system/ufw-kiri.service")
KIRI_DROPIN_DIR = Path("/etc/systemd/system/kiri.service.d")
KIRI_DROPIN_FILE = KIRI_DROPIN_DIR / "10-ufw-kiri.conf"

NFT_TABLE_NAME = "ufw_kiri"
KIRI_NFT_TABLE_NAME = "kiri"  # Kiri's own `table ip kiri` (forward priority filter/0)
DEFAULT_PROTO = "tcp"
DEFAULT_V4_SUBNETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
DEFAULT_V6_SUBNETS = ["fd00::/8"]
# Kiri's NetworkManager drop-in marks kiri*, kv* and kx* interfaces unmanaged.
# Only kiri* are container bridges; kv*/kx* are reported by `check`, never
# silently pulled into the shield's scope.
KIRI_BRIDGE_PREFIXES = ("kiri", "kv", "kx")

# One PATH for both subprocess execution and command discovery. Keeping these in
# sync avoids "found but not executable" surprises under sudo's secure_path.
COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"

ALLOW_COMMENT_RE = re.compile(
    r"^\[(?:\s*)(?P<num>\d+)\]\s+.+?\s+(?:ALLOW|DENY|REJECT|LIMIT)\s+FWD\s+"
    r"(?P<from_spec>.+?)\s+#\s+allow\s+"
    r"(?P<instance>[-_.A-Za-z0-9]+?)(?P<v6>/v6)?"
    r"(?:\s+(?P<port>\d+)/(?P<proto>tcp|udp)(?:\s+(?P<network>\S+))?)?\s*$"
)
PORT_ARG_RE = re.compile(r"^(?P<port>\d+)(?:/(?P<proto>tcp|udp))?$")

SubnetMode = Literal["private", "auto", "custom"]


class UfwKiriError(RuntimeError):
    """Domain error with user-facing message."""


@dataclass(slots=True, frozen=True)
class UfwRuleRef:
    number: int
    instance: str
    is_v6: bool
    from_addr: str = "any"
    port: str = ""
    proto: str = ""
    network: str = ""
    raw_line: str = ""

    @property
    def label(self) -> str:
        return f"{self.instance}/v6" if self.is_v6 else self.instance


@dataclass(slots=True)
class Config:
    mode: SubnetMode = "private"
    custom_subnets: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path = CONFIG_FILE) -> Config:
        if not path.exists():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise UfwKiriError(f"Failed to read {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise UfwKiriError(f"Failed to read {path}: expected a JSON object.")
        mode = data.get("mode", "private")
        if mode not in ("private", "auto", "custom"):
            warn(f"Unknown subnet mode '{mode}' in {path}; falling back to 'private'.")
            mode = "private"
        raw_custom = data.get("custom_subnets", [])
        if not isinstance(raw_custom, list) or not all(isinstance(x, str) for x in raw_custom):
            warn(f"Malformed 'custom_subnets' in {path}; ignoring it.")
            raw_custom = []
        return cls(mode=mode, custom_subnets=list(raw_custom))

    def save(self, path: Path = CONFIG_FILE) -> None:
        payload = {
            "mode": self.mode,
            "custom_subnets": self.custom_subnets,
        }
        atomic_write_text(path, json.dumps(payload, indent=2) + "\n", mode=0o644)


class UnixSocketHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client speaking directly over a Unix domain socket."""

    def __init__(self, socket_path: Path, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class KiriClient:
    """Zero-dependency client for Kiri's Docker Engine API socket."""

    def __init__(self, socket_path: Path = DEFAULT_KIRI_SOCKET) -> None:
        self.socket_path = socket_path

    def request_json(self, method: str, path: str, timeout: float = 10.0) -> tuple[int, Any]:
        if not self.socket_path.exists():
            raise UfwKiriError(
                f"Kiri socket not found at {self.socket_path}. "
                "Is kiri.service running? (Try: sudo systemctl start kiri)"
            )
        conn = UnixSocketHTTPConnection(self.socket_path, timeout=timeout)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            body = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            raise UfwKiriError(
                f"Failed to communicate with Kiri at {self.socket_path}: {exc}"
            ) from exc
        finally:
            conn.close()

        if not body:
            return resp.status, None
        text = body.decode("utf-8", errors="replace")
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = text
        # Kiri answers unimplemented Engine API endpoints with a plain-text
        # "Kiri does not support ... yet" rather than a partial result.
        if resp.status >= 400 and isinstance(data, str) and "Kiri does not support" in data:
            raise UfwKiriError(f"Kiri API error on {method} {path} (HTTP {resp.status}): {data}")
        return resp.status, data

    def ping(self, timeout: float = 2.0) -> bool:
        if not self.socket_path.exists():
            return False
        try:
            status, _ = self.request_json("GET", "/_ping", timeout=timeout)
            return status == 200
        except UfwKiriError:
            return False

    def wait_ready(self, wait_seconds: float = 15.0) -> None:
        deadline = time.monotonic() + wait_seconds
        while True:
            if self.ping(timeout=2.0):
                return
            if time.monotonic() >= deadline:
                raise UfwKiriError(
                    f"Timed out waiting {wait_seconds:.0f}s for Kiri socket {self.socket_path}."
                )
            time.sleep(0.5)

    def inspect_container(self, instance: str) -> dict[str, Any] | None:
        encoded = urllib.parse.quote(instance, safe="")
        status, data = self.request_json("GET", f"/containers/{encoded}/json")
        if status == 404:
            return None
        if status != 200 or not isinstance(data, dict):
            msg = data.get("message") if isinstance(data, dict) else data
            raise UfwKiriError(f"Kiri API error inspecting '{instance}' (HTTP {status}): {msg}")
        return data

    def list_networks(self) -> list[dict[str, Any]]:
        status, data = self.request_json("GET", "/networks")
        if status != 200 or not isinstance(data, list):
            raise UfwKiriError(f"Kiri API error listing networks (HTTP {status}): {data}")
        return data

    def get_network_subnets(self) -> tuple[list[str], list[str]]:
        v4: list[str] = []
        v6: list[str] = []
        for net in self.list_networks():
            ipam = net.get("IPAM") or {}
            for cfg in ipam.get("Config") or []:
                subnet = cfg.get("Subnet")
                if not subnet:
                    continue
                try:
                    parsed = ipaddress.ip_network(subnet, strict=False)
                except ValueError:
                    continue
                if parsed.version == 4:
                    v4.append(str(parsed))
                else:
                    v6.append(str(parsed))
        return collapse_cidrs(v4, 4), collapse_cidrs(v6, 6)


def err(msg: str) -> None:
    print(msg, file=sys.stderr)


def warn(msg: str) -> None:
    print(f"WARN: {msg}", file=sys.stderr)


def info(msg: str) -> None:
    print(f"INFO: {msg}", file=sys.stderr)


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp_path, mode)
        tmp_path.replace(path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def which(cmd: str) -> str | None:
    """Look up a command using the same PATH that run_cmd() gives children."""
    return shutil.which(cmd, path=COMMAND_PATH)


def run_cmd(
    cmd: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["PATH"] = COMMAND_PATH
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            text=True,
            capture_output=True,
            env=env,
        )
    except FileNotFoundError as exc:
        if not check:
            # Optional probes (iptables/ip6tables/nft) must degrade gracefully.
            return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: command not found")
        raise UfwKiriError(f"Required command not found: {cmd[0]}") from exc

    if check and proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise UfwKiriError(f"Command {' '.join(shlex.quote(c) for c in cmd)} failed: {detail}")
    return proc


def require_root() -> None:
    if os.geteuid() != 0:
        raise UfwKiriError("Please run as root (e.g., with sudo).")


def require_ufw_active() -> None:
    if which("ufw") is None:
        raise UfwKiriError("'ufw' executable not found.")
    proc = run_cmd(["ufw", "status"], check=False)
    if proc.returncode != 0 or "Status: active" not in proc.stdout:
        raise UfwKiriError(
            "UFW is disabled or failed to query status. Enable UFW first (sudo ufw enable)."
        )


def require_nft() -> None:
    if which("nft") is None:
        raise UfwKiriError(
            "'nft' (nftables) executable not found. Install it: sudo apt install nftables"
        )


def collapse_cidrs(cidrs: list[str], version: Literal[4, 6]) -> list[str]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in cidrs:
        net = ipaddress.ip_network(raw, strict=False)
        if net.version == version:
            nets.append(net)  # type: ignore[arg-type]
    if not nets:
        return []
    return [str(n) for n in ipaddress.collapse_addresses(nets)]  # type: ignore[arg-type]


def split_and_validate_cidrs(raw_cidrs: list[str]) -> tuple[list[str], list[str]]:
    v4: list[str] = []
    v6: list[str] = []
    for item in raw_cidrs:
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise UfwKiriError(f"Invalid CIDR subnet '{item}': {exc}") from exc
        if net.version == 4:
            v4.append(str(net))
        else:
            v6.append(str(net))
    return collapse_cidrs(v4, 4), collapse_cidrs(v6, 6)


def resolve_trusted_subnets(config: Config, kiri: KiriClient) -> tuple[list[str], list[str]]:
    if config.mode == "private":
        return collapse_cidrs(DEFAULT_V4_SUBNETS, 4), collapse_cidrs(DEFAULT_V6_SUBNETS, 6)
    if config.mode == "custom":
        return split_and_validate_cidrs(config.custom_subnets)
    return kiri.get_network_subnets()


def _normalize_ufw_from(from_spec: str) -> str:
    cleaned = from_spec.strip()
    if cleaned.endswith(" (v6)"):
        cleaned = cleaned[:-5].strip()
    if cleaned.lower().startswith("anywhere"):
        return "any"
    return cleaned.split()[0]


def _from_matches(a: str, b: str) -> bool:
    if a == b:
        return True
    if a == "any" or b == "any":
        return False
    try:
        return ipaddress.ip_network(a, strict=False) == ipaddress.ip_network(b, strict=False)
    except ValueError:
        return a == b


def parse_ufw_numbered() -> list[UfwRuleRef]:
    proc = run_cmd(["ufw", "status", "numbered"])
    rules: list[UfwRuleRef] = []
    for line in proc.stdout.splitlines():
        m = ALLOW_COMMENT_RE.match(line)
        if not m:
            continue
        rules.append(
            UfwRuleRef(
                number=int(m.group("num")),
                instance=m.group("instance"),
                is_v6=bool(m.group("v6")),
                from_addr=_normalize_ufw_from(m.group("from_spec")),
                port=m.group("port") or "",
                proto=m.group("proto") or "",
                network=m.group("network") or "",
                raw_line=line,
            )
        )
    return rules


def filter_ufw_rules(
    rules: list[UfwRuleRef],
    instance: str = "",
    port: str = "",
    proto: str = "",
    network: str = "",
    from_addr: str = "",
    *,
    include_v6_suffix: bool = True,
) -> list[UfwRuleRef]:
    matched: list[UfwRuleRef] = []
    target_instance = instance
    target_is_v6: bool | None = None
    if instance.endswith("/v6"):
        target_instance = instance[:-3]
        target_is_v6 = True
    elif not include_v6_suffix:
        target_is_v6 = False

    for r in rules:
        if target_instance and r.instance != target_instance:
            continue
        if target_is_v6 is not None and r.is_v6 != target_is_v6:
            continue
        if port and r.port != port:
            continue
        if proto and r.proto != proto:
            continue
        if network and r.network != network:
            continue
        if from_addr and not _from_matches(r.from_addr, from_addr):
            continue
        matched.append(r)
    return matched


def parse_port_arg(raw_port: str) -> tuple[str, str]:
    if not raw_port:
        return "", ""
    m = PORT_ARG_RE.fullmatch(raw_port)
    if not m:
        raise UfwKiriError(
            f'Invalid port syntax: "{raw_port}". Expected PORT, PORT/tcp, or PORT/udp.'
        )
    port_num = int(m.group("port"))
    if not (1 <= port_num <= 65535):
        raise UfwKiriError(f'Port out of range (1-65535): "{raw_port}".')
    proto = m.group("proto") or DEFAULT_PROTO
    return str(port_num), proto


def validate_from_arg(from_addr: str) -> str:
    if from_addr == "any":
        return "any"
    try:
        return str(ipaddress.ip_network(from_addr, strict=False))
    except ValueError as exc:
        raise UfwKiriError(f'Invalid source IP/CIDR "{from_addr}": {exc}') from exc


def resolve_instance_name(kiri: KiriClient, instance_id_or_name: str) -> str:
    if not kiri.ping(timeout=1.5):
        return instance_id_or_name
    try:
        data = kiri.inspect_container(instance_id_or_name)
    except UfwKiriError:
        return instance_id_or_name
    if not data:
        return instance_id_or_name
    name = str(data.get("Name", "")).lstrip("/")
    if name and re.fullmatch(r"[-_.A-Za-z0-9]+", name):
        return name
    return instance_id_or_name


def _format_nft_ports(expr: str) -> str:
    if ":" in expr:
        start, end = expr.split(":", 1)
        return f"{start}-{end}"
    if "," in expr:
        parts = ", ".join(p.strip() for p in expr.split(",") if p.strip())
        return f"{{ {parts} }}"
    return expr


def translate_iptables_rule_to_nft(rule_line: str, family: Literal[4, 6]) -> str | None:
    """Translate a single `iptables -S ufw-user-forward` / `ip6tables -S ufw6-user-forward` rule."""
    tokens = shlex.split(rule_line)
    if len(tokens) < 2 or tokens[0] != "-A":
        return None

    idx = 2  # skip '-A', '<chain>'
    in_iface: tuple[bool, str] | None = None
    out_iface: tuple[bool, str] | None = None
    src_ip: tuple[bool, str] | None = None
    dst_ip: tuple[bool, str] | None = None
    proto: tuple[bool, str] | None = None
    dports: tuple[bool, str] | None = None
    sports: tuple[bool, str] | None = None
    target: str | None = None
    reject_with: str | None = None

    while idx < len(tokens):
        negated = False
        if tokens[idx] == "!":
            negated = True
            idx += 1
            if idx >= len(tokens):
                return None
        flag = tokens[idx]
        idx += 1

        def next_val() -> str:
            nonlocal idx
            if idx >= len(tokens):
                raise ValueError(f"missing argument for {flag}")
            val = tokens[idx]
            idx += 1
            return val

        try:
            if flag in ("-i", "--in-interface"):
                in_iface = (negated, next_val().replace("+", "*"))
            elif flag in ("-o", "--out-interface"):
                out_iface = (negated, next_val().replace("+", "*"))
            elif flag in ("-s", "--source"):
                src_ip = (negated, str(ipaddress.ip_network(next_val(), strict=False)))
            elif flag in ("-d", "--destination"):
                dst_ip = (negated, str(ipaddress.ip_network(next_val(), strict=False)))
            elif flag in ("-p", "--protocol"):
                proto = (negated, next_val())
            elif flag in ("--dport", "--destination-port", "--dports", "--destination-ports"):
                dports = (negated, next_val())
            elif flag in ("--sport", "--source-port", "--sports", "--source-ports"):
                sports = (negated, next_val())
            elif flag in ("-m", "--match"):
                mod = next_val()
                if mod in ("tcp", "udp", "multiport"):
                    continue
                if mod == "comment":
                    if idx < len(tokens) and tokens[idx] == "--comment":
                        idx += 1
                        _ = next_val()
                    continue
                return None
            elif flag in ("-j", "--jump"):
                target = next_val()
            elif flag == "--reject-with":
                reject_with = next_val()
            else:
                return None
        except ValueError:
            return None

    if target == "ACCEPT":
        verdict = "accept"
    elif target == "DROP":
        verdict = "drop"
    elif target == "REJECT":
        verdict = "reject with tcp reset" if reject_with == "tcp-reset" else "reject"
    else:
        return None

    if out_iface is not None:
        neg, iface = out_iface
        if not neg and not iface.startswith("kiri"):
            return None

    parts: list[str] = []
    if src_ip is None and dst_ip is None:
        parts.append("meta nfproto ipv4" if family == 4 else "meta nfproto ipv6")

    if in_iface is not None:
        neg, iface = in_iface
        parts.append(f'iifname {"!= " if neg else ""}"{iface}"')

    if out_iface is not None:
        neg, iface = out_iface
        parts.append(f'oifname {"!= " if neg else ""}"{iface}"')

    ip_kw = "ip" if family == 4 else "ip6"
    if src_ip is not None:
        neg, cidr = src_ip
        parts.append(f"{ip_kw} saddr {'!= ' if neg else ''}{cidr}")
    if dst_ip is not None:
        neg, cidr = dst_ip
        parts.append(f"{ip_kw} daddr {'!= ' if neg else ''}{cidr}")

    if proto is not None:
        neg, p = proto
        if p == "all":
            if neg:
                return None
        elif p in ("tcp", "udp") and not neg and (dports is not None or sports is not None):
            if sports is not None:
                sneg, sval = sports
                parts.append(f"{p} sport {'!= ' if sneg else ''}{_format_nft_ports(sval)}")
            if dports is not None:
                dneg, dval = dports
                parts.append(f"{p} dport {'!= ' if dneg else ''}{_format_nft_ports(dval)}")
        else:
            if dports is not None or sports is not None:
                return None
            parts.append(f"meta l4proto {'!= ' if neg else ''}{p}")
    elif dports is not None or sports is not None:
        return None

    parts.append(verdict)
    return " ".join(parts)


def collect_ufw_forward_nft_rules() -> tuple[list[str], list[str]]:
    """Return (translated nft rules, skipped iptables rules).

    ufw-docker hangs the whole `ufw-user-forward` chain off DOCKER-USER, so
    every user rule is enforced. Here rules are translated one by one; anything
    the translator cannot express must be surfaced by callers instead of being
    silently dropped from the shield.
    """
    nft_rules: list[str] = []
    skipped: list[str] = []

    p4 = run_cmd(["iptables", "-S", "ufw-user-forward"], check=False)
    if p4.returncode == 0:
        for line in p4.stdout.splitlines():
            if not line.startswith("-A "):
                continue
            translated = translate_iptables_rule_to_nft(line, family=4)
            if translated is not None:
                nft_rules.append(translated)
            else:
                skipped.append(line)

    if which("ip6tables") is not None:
        p6 = run_cmd(["ip6tables", "-S", "ufw6-user-forward"], check=False)
        if p6.returncode == 0:
            for line in p6.stdout.splitlines():
                if not line.startswith("-A "):
                    continue
                translated = translate_iptables_rule_to_nft(line, family=6)
                if translated is not None:
                    nft_rules.append(translated)
                else:
                    skipped.append(line)

    return nft_rules, skipped


def report_skipped_rules(skipped: list[str]) -> None:
    if not skipped:
        return
    warn(f"{len(skipped)} UFW forward rule(s) could not be translated into nftables; "
         "they will NOT be enforced by the ufw-kiri shield:")
    for line in skipped:
        warn(f"  unsupported: {line}")
    warn("Check `ufw status numbered` and rewrite the rule with plain "
         "`ufw route allow ...` if you need it.")


def render_nft_ruleset(
    v4_subnets: list[str],
    v6_subnets: list[str],
    user_rules: list[str],
) -> str:
    lines: list[str] = [
        "#!/usr/sbin/nft -f",
        "# Managed by ufw-kiri. Do not edit manually; use `ufw-kiri` commands.",
        f"table inet {NFT_TABLE_NAME}",
        f"delete table inet {NFT_TABLE_NAME}",
        "",
        f"table inet {NFT_TABLE_NAME} {{",
        "    set trusted_v4 {",
        "        type ipv4_addr",
        "        flags interval",
    ]
    if v4_subnets:
        lines.append(f"        elements = {{ {', '.join(v4_subnets)} }}")
    lines.extend([
        "    }",
        "",
        "    set trusted_v6 {",
        "        type ipv6_addr",
        "        flags interval",
    ])
    if v6_subnets:
        lines.append(f"        elements = {{ {', '.join(v6_subnets)} }}")
    lines.extend([
        "    }",
        "",
        "    chain ufw_kiri_user {",
    ])
    for rule in user_rules:
        lines.append(f"        {rule}")
    lines.extend([
        "    }",
        "",
        "    chain ufw_kiri_logging_deny {",
        '        limit rate 3/minute burst 10 packets log prefix "[UFW KIRI BLOCK] "',
        "        drop",
        "    }",
        "",
        "    chain ufw_kiri_forward {",
        # Same order as ufw-docker's DOCKER-USER block: user chain first, so a
        # `ufw route deny` is not bypassed by the established/related accept.
        "        jump ufw_kiri_user",
        "        ct state established,related accept",
        "        ct state invalid drop",
        '        iifname "kiri*" accept',
    ])
    if v4_subnets:
        lines.append("        ip saddr @trusted_v4 accept")
    if v6_subnets:
        lines.append("        ip6 saddr @trusted_v6 accept")
    lines.extend([
        "        jump ufw_kiri_logging_deny",
        "    }",
        "",
        "    chain forward {",
        "        type filter hook forward priority 10; policy accept;",
        '        oifname "kiri*" jump ufw_kiri_forward',
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def validate_and_apply_nft(ruleset_text: str, *, persist: bool = True) -> None:
    require_nft()
    fd, tmp_name = tempfile.mkstemp(prefix="ufw-kiri-", suffix=".nft")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(ruleset_text)
        # nftables' "Safely updating ruleset" recipe: check first, load second,
        # and persist only after the load succeeds so a rejected ruleset never
        # replaces the last known-good copy.
        run_cmd(["nft", "-c", "-f", str(tmp_path)])
        run_cmd(["nft", "-f", str(tmp_path)])
    finally:
        tmp_path.unlink(missing_ok=True)

    if persist:
        atomic_write_text(NFT_RULES_FILE, ruleset_text, mode=0o644)


def sync_nftables(config: Config, kiri: KiriClient) -> tuple[str, list[str]]:
    v4_subnets, v6_subnets = resolve_trusted_subnets(config, kiri)
    user_rules, skipped = collect_ufw_forward_nft_rules()
    ruleset = render_nft_ruleset(v4_subnets, v6_subnets, user_rules)
    validate_and_apply_nft(ruleset, persist=True)
    return ruleset, skipped


def sync_and_report(config: Config, kiri: KiriClient) -> str:
    ruleset, skipped = sync_nftables(config, kiri)
    report_skipped_rules(skipped)
    return ruleset


def cmd_list(args: argparse.Namespace, kiri: KiriClient) -> int:
    require_ufw_active()
    instance = resolve_instance_name(kiri, args.instance) if args.instance else ""
    port, proto = parse_port_arg(args.port or "")
    matched = filter_ufw_rules(parse_ufw_numbered(), instance, port, proto, args.network or "")
    for r in matched:
        print(r.raw_line)
    return 0


def cmd_status(_args: argparse.Namespace, _kiri: KiriClient) -> int:
    require_ufw_active()
    for r in parse_ufw_numbered():
        print(r.raw_line)

    _, skipped = collect_ufw_forward_nft_rules()
    report_skipped_rules(skipped)

    if which("nft") is None:
        warn("'nft' not found; cannot report shield status.")
        return 0

    proc = run_cmd(["nft", "list", "table", "inet", NFT_TABLE_NAME], check=False)
    active = proc.returncode == 0
    err(f"\n# nftables table inet {NFT_TABLE_NAME}: {'active' if active else 'inactive'}")
    if not active:
        warn(
            "Shield table is NOT loaded: Kiri published ports are currently unfiltered "
            "by ufw-kiri. Run `ufw-kiri sync`, or `ufw-kiri install --system` to also "
            "set up the boot chain."
        )
    if not NFT_RULES_FILE.exists():
        warn(f"{NFT_RULES_FILE} is missing; the boot drop-in has nothing to load.")
    if which("systemctl") is not None and not KIRI_DROPIN_FILE.exists():
        warn(f"{KIRI_DROPIN_FILE} is missing; the shield will not be present "
             "during the first seconds of a kiri.service start.")

    kiri_table = run_cmd(["nft", "list", "table", "ip", KIRI_NFT_TABLE_NAME], check=False)
    if kiri_table.returncode == 0:
        err(f"\n# Kiri's own table ip {KIRI_NFT_TABLE_NAME} is present "
            "(its forward chain runs at priority filter/0, ours at 10).")
    else:
        warn(f"Kiri's table ip {KIRI_NFT_TABLE_NAME} was not found; Kiri may be "
             "relaying published ports in userspace (INPUT path), which this "
             "forward-hook shield cannot govern -- use `ufw allow` there.")
    return 0


def delete_matching_rules(
    instance: str,
    port: str = "",
    proto: str = "",
    network: str = "",
    from_addr: str = "",
    *,
    include_v6_suffix: bool = True,
) -> int:
    rules = filter_ufw_rules(
        parse_ufw_numbered(),
        instance,
        port,
        proto,
        network,
        from_addr,
        include_v6_suffix=include_v6_suffix,
    )
    for r in sorted(rules, key=lambda x: x.number, reverse=True):
        print(f'delete "{r.number}"')
        run_cmd(["ufw", "delete", str(r.number)], input_text="y\n", check=False)
    return len(rules)


def add_ufw_route_rule(
    instance_label: str,
    ip_addr: str,
    port: str,
    proto: str,
    network: str,
    from_addr: str = "any",
) -> bool:
    if from_addr != "any":
        src_ver = ipaddress.ip_network(from_addr, strict=False).version
        dst_ver = ipaddress.ip_address(ip_addr).version
        if src_ver != dst_ver:
            return False

    print(f"allow {instance_label} {port}/{proto} {network} (from {from_addr})")
    cmd = ["ufw", "route", "allow", "proto", proto, "from", from_addr, "to", ip_addr]
    comment = f"allow {instance_label}"
    if port:
        cmd.extend(["port", port])
        comment = f"{comment} {port}/{proto}"
    if network:
        comment = f"{comment} {network}"
    cmd.extend(["comment", comment])

    existing = filter_ufw_rules(
        parse_ufw_numbered(),
        instance_label,
        port,
        proto,
        network,
        from_addr,
        include_v6_suffix=False,
    )
    if existing:
        dry = run_cmd(["ufw", "--dry-run", *cmd[1:]], check=False)
        if "Skipping" in dry.stdout:
            return True
        err("Remove outdated rule.")
        delete_matching_rules(
            instance_label,
            port,
            proto,
            network,
            from_addr,
            include_v6_suffix=False,
        )

    print(" ".join(cmd))
    run_cmd(cmd)
    return True


def allow_container(
    kiri: KiriClient,
    instance_arg: str,
    port_filter: str = "",
    proto_filter: str = "",
    network_filter: str = "",
    from_addr: str = "any",
    *,
    prune_if_missing: bool = False,
) -> set[tuple[str, str, str, str]] | None:
    instance_name = resolve_instance_name(kiri, instance_arg)
    data = kiri.inspect_container(instance_name)
    if data is None:
        if prune_if_missing:
            return set()
        raise UfwKiriError(f'Kiri container "{instance_name}" does not exist.')

    state = data.get("State") or {}
    if not state.get("Running"):
        if prune_if_missing:
            if state.get("Restarting"):
                time.sleep(2.0)
                data = kiri.inspect_container(instance_name) or data
                state = data.get("State") or {}
            if not state.get("Running"):
                warn(f'Container "{instance_name}" exists but is stopped; keeping existing UFW rule.')
                return None
        else:
            raise UfwKiriError(f'Container "{instance_name}" is not running.')

    host_cfg = data.get("HostConfig") or {}
    if host_cfg.get("NetworkMode") == "host":
        raise UfwKiriError(
            f'Container "{instance_name}" uses host networking (--network host). '
            "Use standard `ufw allow <port>` instead of ufw-kiri."
        )

    net_settings = data.get("NetworkSettings") or {}
    networks = net_settings.get("Networks") or {}
    net_addrs: list[tuple[str, str, bool]] = []
    for net_name, cfg in networks.items():
        if network_filter and net_name != network_filter:
            continue
        v4_ip = (cfg or {}).get("IPAddress") or ""
        v6_ip = (cfg or {}).get("GlobalIPv6Address") or ""
        if v4_ip:
            net_addrs.append((net_name, v4_ip, False))
        if v6_ip:
            net_addrs.append((net_name, v6_ip, True))

    if not net_addrs:
        raise UfwKiriError(f'Could not find running bridge IP addresses for "{instance_name}".')

    ports_map = net_settings.get("Ports") or {}
    published = {key: bindings for key, bindings in ports_map.items() if bindings}
    if not published:
        if prune_if_missing:
            return set()
        raise UfwKiriError(f'"{instance_name}" does not have any published ports.')

    applied: set[tuple[str, str, str, str]] = set()
    saw_only_loopback = True
    has_container_v6 = any(is_v6 for _, _, is_v6 in net_addrs)
    published_host_ports_for_v6_note: list[str] = []

    for port_proto, bindings in published.items():
        if "/" not in port_proto:
            continue
        c_port, c_proto = port_proto.split("/", 1)
        if port_filter and (c_port != port_filter or c_proto != proto_filter):
            continue

        for b in bindings:
            host_ip = (b or {}).get("HostIp") or ""
            host_port = (b or {}).get("HostPort") or c_port
            if host_ip not in ("127.0.0.1", "::1"):
                saw_only_loopback = False
                if not has_container_v6 and host_ip in ("", "0.0.0.0", "::"):
                    published_host_ports_for_v6_note.append(f"{host_port}/{c_proto}")

        for net_name, ip_addr, is_v6 in net_addrs:
            label = f"{instance_name}/v6" if is_v6 else instance_name
            if add_ufw_route_rule(label, ip_addr, c_port, c_proto, net_name, from_addr=from_addr):
                applied.add((label, c_port, c_proto, net_name))

    if not applied:
        if prune_if_missing:
            return set()
        raise UfwKiriError(
            f'Failed to add rule(s): cannot find published port {port_filter}/{proto_filter} '
            f'on container "{instance_name}".'
        )

    if saw_only_loopback:
        warn(
            f'Published port(s) on "{instance_name}" are bound only to loopback (127.0.0.1/::1); '
            "remote hosts cannot reach them anyway."
        )
    elif published_host_ports_for_v6_note:
        unique_ports = ", ".join(sorted(set(published_host_ports_for_v6_note)))
        info(
            f'Container "{instance_name}" has no routed container IPv6 address. '
            f"Note that Kiri relays host IPv6 bindings ({unique_ports}) via the daemon on INPUT "
            "(still blocked by UFW unless allowed via `ufw allow`)."
        )

    return applied


def cmd_allow(args: argparse.Namespace, kiri: KiriClient) -> int:
    require_ufw_active()
    require_nft()
    port, proto = parse_port_arg(args.port or "")
    from_addr = validate_from_arg(args.source)
    allow_container(kiri, args.instance, port, proto, args.network or "", from_addr=from_addr)
    config = Config.load()
    sync_and_report(config, kiri)
    return 0


def cmd_delete_allow(args: argparse.Namespace, kiri: KiriClient) -> int:
    require_ufw_active()
    require_nft()
    instance = resolve_instance_name(kiri, args.instance)
    port, proto = parse_port_arg(args.port or "")
    from_addr = validate_from_arg(args.source) if args.source else ""
    delete_matching_rules(instance, port, proto, args.network or "", from_addr=from_addr)
    config = Config.load()
    sync_and_report(config, kiri)
    return 0


def cmd_reload(args: argparse.Namespace, kiri: KiriClient) -> int:
    require_ufw_active()
    require_nft()
    kiri.wait_ready(wait_seconds=args.wait)

    existing_rules = parse_ufw_numbered()
    grouped: dict[tuple[str, str, str, str, str], list[UfwRuleRef]] = {}
    for r in existing_rules:
        key = (r.instance, r.port, r.proto, r.network, r.from_addr)
        grouped.setdefault(key, []).append(r)

    for (instance, port, proto, network, from_addr), refs in grouped.items():
        err(f"Reloading rule for {instance} {port}/{proto} {network} (from {from_addr})".strip())
        try:
            applied = allow_container(
                kiri,
                instance,
                port,
                proto,
                network,
                from_addr=from_addr,
                prune_if_missing=True,
            )
        except UfwKiriError as exc:
            warn(f"Skipping rule reload for {instance}: {exc}")
            continue

        if applied is None:
            continue

        for ref in refs:
            if (ref.label, ref.port, ref.proto, ref.network) not in applied:
                err(
                    f"Deleting stale rule for {ref.label} {ref.port}/{ref.proto} {ref.network}".strip()
                )
                delete_matching_rules(
                    ref.label,
                    ref.port,
                    ref.proto,
                    ref.network,
                    ref.from_addr,
                    include_v6_suffix=False,
                )

    config = Config.load()
    sync_and_report(config, kiri)
    return 0


def cmd_sync(_args: argparse.Namespace, kiri: KiriClient) -> int:
    require_ufw_active()
    require_nft()
    config = Config.load()
    sync_and_report(config, kiri)
    err(f"Synced UFW forward rules into nftables table inet {NFT_TABLE_NAME}.")
    return 0


def cmd_apply_nft(_args: argparse.Namespace, _kiri: KiriClient) -> int:
    require_nft()
    if not NFT_RULES_FILE.exists():
        # Not an error: a fresh install may start kiri.service before `install`.
        return 0
    # The systemd drop-in uses `ExecStartPre=-` so a bad ruleset never blocks
    # kiri.service. Validate explicitly and make the failure loud in the journal.
    check = run_cmd(["nft", "-c", "-f", str(NFT_RULES_FILE)], check=False)
    if check.returncode != 0:
        warn(f"Saved ruleset {NFT_RULES_FILE} failed validation; shield NOT loaded: "
             f"{check.stderr.strip() or check.stdout.strip()}")
        return 1
    apply = run_cmd(["nft", "-f", str(NFT_RULES_FILE)], check=False)
    if apply.returncode != 0:
        warn(f"Failed to load {NFT_RULES_FILE}; shield NOT loaded: "
             f"{apply.stderr.strip() or apply.stdout.strip()}")
        return 1
    return 0


def build_config_from_subnet_args(args: argparse.Namespace) -> Config:
    if args.subnets is None:
        return Config(mode="private", custom_subnets=[])
    if len(args.subnets) == 0:
        return Config(mode="auto", custom_subnets=[])
    split_and_validate_cidrs(args.subnets)
    return Config(mode="custom", custom_subnets=list(args.subnets))


def list_kiri_interfaces() -> dict[str, list[str]]:
    """Group /sys/class/net entries by Kiri's documented naming prefixes."""
    found: dict[str, list[str]] = {p: [] for p in KIRI_BRIDGE_PREFIXES}
    net_dir = Path("/sys/class/net")
    if not net_dir.is_dir():
        return found
    try:
        names = sorted(p.name for p in net_dir.iterdir())
    except OSError:
        return found
    for name in names:
        for prefix in KIRI_BRIDGE_PREFIXES:
            if name.startswith(prefix):
                found[prefix].append(name)
                break
    return found


def cmd_check(args: argparse.Namespace, kiri: KiriClient) -> int:
    require_ufw_active()
    require_nft()
    # With --kiri-subnets this is a hypothetical preview ("what if these CIDRs
    # were trusted?"), so build the config from CLI args. Without it, preview
    # the saved config, matching sync/allow/delete/reload, so the diff reflects
    # the real current state instead of the built-in private defaults.
    cfg = (
        build_config_from_subnet_args(args)
        if args.subnets is not None
        else Config.load()
    )
    v4_subnets, v6_subnets = resolve_trusted_subnets(cfg, kiri)
    user_rules, skipped = collect_ufw_forward_nft_rules()
    new_ruleset = render_nft_ruleset(v4_subnets, v6_subnets, user_rules)

    old_ruleset = NFT_RULES_FILE.read_text(encoding="utf-8") if NFT_RULES_FILE.exists() else ""
    err(f"\n########## diff {NFT_RULES_FILE} ##########")
    diff = list(
        difflib.unified_diff(
            old_ruleset.splitlines(keepends=True),
            new_ruleset.splitlines(keepends=True),
            fromfile=str(NFT_RULES_FILE),
            tofile=f"{NFT_RULES_FILE} (proposed)",
        )
    )
    if diff:
        sys.stdout.writelines(diff)
    else:
        err("No changes to nftables ruleset.")
    report_skipped_rules(skipped)

    err(f"\n########## nft list table inet {NFT_TABLE_NAME} ##########")
    proc = run_cmd(["nft", "list", "table", "inet", NFT_TABLE_NAME], check=False)
    if proc.returncode == 0:
        print(proc.stdout)
    else:
        err(f"(table inet {NFT_TABLE_NAME} is not currently loaded)")
        warn("Shield table is not loaded right now; run `ufw-kiri install` or `sync`.")

    kiri_table = run_cmd(["nft", "list", "table", "ip", KIRI_NFT_TABLE_NAME], check=False)
    err(f"\n########## Kiri table ip {KIRI_NFT_TABLE_NAME} ##########")
    if kiri_table.returncode == 0:
        err("present (forward chain at priority filter/0; our shield runs at 10)")
    else:
        warn("absent: Kiri may relay published ports in userspace (INPUT path), "
             "which this forward-hook shield cannot govern -- use `ufw allow`.")

    err("\n########## boot chain ##########")
    for label, ok in (
        (f"persisted ruleset {NFT_RULES_FILE}", NFT_RULES_FILE.exists()),
        (f"installed script {BIN_LOCATION}", BIN_LOCATION.exists()),
        (f"systemd unit {SYSTEMD_SERVICE_FILE}", SYSTEMD_SERVICE_FILE.exists()),
        (f"kiri.service drop-in {KIRI_DROPIN_FILE}", KIRI_DROPIN_FILE.exists()),
    ):
        err(f"  [{'ok' if ok else 'MISSING'}] {label}")
    if not (NFT_RULES_FILE.exists() and BIN_LOCATION.exists() and KIRI_DROPIN_FILE.exists()):
        warn("Boot chain is incomplete: run `ufw-kiri install --system` and reboot once "
             "to verify the shield is loaded before kiri.service starts.")

    ifaces = list_kiri_interfaces()
    extra = ifaces["kv"] + ifaces["kx"]
    err("\n########## Kiri interfaces ##########")
    err(f"  kiri*: {', '.join(ifaces['kiri']) or '(none)'}")
    if extra:
        warn(f"Found kv*/kx* interfaces ({', '.join(extra)}). The shield is scoped to "
             'oifname "kiri*" only, matching Kiri\'s own forward chain; these '
             "interfaces are intentionally outside its scope.")
    else:
        err("  kv*/kx*: (none)")

    after_rules = Path("/etc/ufw/after.rules")
    if after_rules.exists() and "# BEGIN UFW AND DOCKER" in after_rules.read_text(
        encoding="utf-8", errors="replace"
    ):
        warn(
            "Detected legacy `# BEGIN UFW AND DOCKER` block in /etc/ufw/after.rules. "
            "If you no longer run Docker Engine, consider cleaning it up."
        )
    docker_user = run_cmd(["iptables", "-S", "DOCKER-USER"], check=False)
    if docker_user.returncode == 0:
        warn("A DOCKER-USER chain exists (Docker CE coexistence). Docker sets the "
             "iptables FORWARD policy to DROP, which can silently break Kiri "
             "container traffic; see Kiri issue #261.")

    if args.system:
        err("\n########## system install plan ##########")
        err(f"Would install script to {BIN_LOCATION}")
        err(f"Would install systemd unit {SYSTEMD_SERVICE_FILE}")
        err(f"Would install kiri.service drop-in {KIRI_DROPIN_FILE}")
    return 0


def install_self() -> Path:
    """Copy the running script to BIN_LOCATION so unit files never point at a
    temp/download path that may disappear before the next boot.
    """
    src_path = Path(__file__).resolve()
    if src_path != BIN_LOCATION:
        BIN_LOCATION.parent.mkdir(parents=True, exist_ok=True)
        needs_copy = not BIN_LOCATION.exists()
        if not needs_copy:
            try:
                needs_copy = BIN_LOCATION.read_bytes() != src_path.read_bytes()
            except OSError:
                needs_copy = True
        if needs_copy:
            shutil.copy2(src_path, BIN_LOCATION)
            err(f"Installed binary to {BIN_LOCATION}")
    os.chmod(BIN_LOCATION, 0o755)
    return BIN_LOCATION


def install_systemd_units(*, force: bool = False) -> None:
    if which("systemctl") is None:
        raise UfwKiriError("Only systemd is supported for service installation.")

    target_bin = install_self()

    if not SYSTEMD_SERVICE_FILE.exists() or force:
        service_text = f"""[Unit]
Description=UFW Kiri Firewall Rules
After=kiri.service ufw.service network-online.target
Requires=kiri.service
PartOf=kiri.service

[Service]
Type=oneshot
ExecStart={target_bin} reload --wait 20
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"""
        atomic_write_text(SYSTEMD_SERVICE_FILE, service_text, mode=0o644)
        err(f"Service file written to {SYSTEMD_SERVICE_FILE}")
    else:
        err(f"Service file already exists at {SYSTEMD_SERVICE_FILE} (use --force to overwrite).")

    if not KIRI_DROPIN_FILE.exists() or force:
        dropin_text = f"""[Service]
# Load persisted nftables drop shield before kiri.service opens bridges/NAT
ExecStartPre=-{target_bin} apply-nft
"""
        KIRI_DROPIN_DIR.mkdir(parents=True, exist_ok=True)
        atomic_write_text(KIRI_DROPIN_FILE, dropin_text, mode=0o644)
        err(f"Drop-in written to {KIRI_DROPIN_FILE}")

    run_cmd(["systemctl", "daemon-reload"])
    run_cmd(["systemctl", "enable", "--now", "ufw-kiri.service"])
    err("Enabled and started ufw-kiri.service.")


def cmd_install(args: argparse.Namespace, kiri: KiriClient) -> int:
    require_ufw_active()
    require_nft()
    cfg = build_config_from_subnet_args(args)
    cfg.save()
    sync_and_report(cfg, kiri)
    err(f"Installed and applied nftables rules in table inet {NFT_TABLE_NAME} ({NFT_RULES_FILE}).")

    if args.system:
        install_systemd_units(force=True)
    return 0


def cmd_install_service(args: argparse.Namespace, _kiri: KiriClient) -> int:
    require_ufw_active()
    require_nft()
    install_systemd_units(force=args.force)
    return 0


def cmd_uninstall(_args: argparse.Namespace, _kiri: KiriClient) -> int:
    if which("systemctl") is not None:
        if SYSTEMD_SERVICE_FILE.exists():
            run_cmd(["systemctl", "stop", "ufw-kiri.service"], check=False)
            run_cmd(["systemctl", "disable", "ufw-kiri.service"], check=False)
            SYSTEMD_SERVICE_FILE.unlink(missing_ok=True)
            err(f"Removed {SYSTEMD_SERVICE_FILE}")
        if KIRI_DROPIN_FILE.exists():
            KIRI_DROPIN_FILE.unlink(missing_ok=True)
            err(f"Removed {KIRI_DROPIN_FILE}")
            if KIRI_DROPIN_DIR.exists() and not any(KIRI_DROPIN_DIR.iterdir()):
                KIRI_DROPIN_DIR.rmdir()
        run_cmd(["systemctl", "daemon-reload"], check=False)

    if which("nft") is not None:
        run_cmd(["nft", "delete", "table", "inet", NFT_TABLE_NAME], check=False)
        err(f"Deleted nftables table inet {NFT_TABLE_NAME} (if present).")

    for path in (NFT_RULES_FILE, CONFIG_FILE):
        if path.exists():
            path.unlink()
            err(f"Removed {path}")
    if STATE_DIR.exists() and not any(STATE_DIR.iterdir()):
        STATE_DIR.rmdir()

    if BIN_LOCATION.exists():
        BIN_LOCATION.unlink()
        err(f"Removed {BIN_LOCATION}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ufw-kiri",
        description="Fix UFW firewall bypass for Kiri container runtime on Linux (via nftables + UFW).",
        epilog="""Examples:
  ufw-kiri install --system          # Install rules, script, systemd units
  ufw-kiri check                     # Preview diff for the saved config
  ufw-kiri check --kiri-subnets 10.0.0.0/8   # Hypothetical preview, no changes
  ufw-kiri status                    # Allowed rules + shield health
  ufw-kiri allow web 80/tcp          # Expose container port 80/tcp
  ufw-kiri allow web 443/tcp mynet --from 192.168.1.0/24
  ufw-kiri list web
  ufw-kiri delete allow web 80/tcp
  ufw-kiri reload                    # Refresh rules after container IP changes
  ufw-kiri --socket /run/kiri/docker.sock allow web 80

Note: --socket is a global option and must appear BEFORE the subcommand.
Note: check without --kiri-subnets previews the saved config; with it, a
      hypothetical one. Neither form changes any file or nftables rule.
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=DEFAULT_KIRI_SOCKET,
        help=f"Path to Kiri Docker API socket (default: {DEFAULT_KIRI_SOCKET})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("install", "check"):
        p = sub.add_parser(name, help=f"{name.capitalize()} ufw-kiri firewall rules")
        subnets_help = (
            "Trusted source CIDRs. Omit for RFC1918 + fd00::/8; "
            "pass empty flag to auto-detect Kiri subnets; or list explicit CIDRs."
            if name == "install"
            else "Preview as if these CIDRs were trusted (no changes made). "
            "Omit to preview the currently saved config."
        )
        p.add_argument(
            "--docker-subnets",
            "--kiri-subnets",
            dest="subnets",
            nargs="*",
            default=None,
            metavar="SUBNET",
            help=subnets_help,
        )
        p.add_argument(
            "--system",
            action="store_true",
            help=f"Install {BIN_LOCATION} and systemd integration.",
        )

    p_svc_inst = sub.add_parser("install-service", help="Install ufw-kiri systemd units")
    p_svc_inst.add_argument("--force", action="store_true", help="Overwrite existing service files")

    sub.add_parser("uninstall", help="Remove ufw-kiri rules, units, and installed script")
    sub.add_parser("status", help="Show ufw-kiri allowed rules and nftables table status")
    sub.add_parser("sync", help="Re-sync nftables table from current UFW route rules")
    sub.add_parser("apply-nft", help="Load persisted /etc/ufw-kiri/rules.nft into kernel")

    p_reload = sub.add_parser("reload", help="Reload container IPs and nftables rules")
    p_reload.add_argument("--wait", type=float, default=15.0, help="Seconds to wait for Kiri socket")

    p_list = sub.add_parser("list", help="List allowed UFW rules for a container")
    p_list.add_argument("instance", nargs="?", default="")
    p_list.add_argument("port", nargs="?", default="")
    p_list.add_argument("network", nargs="?", default="")

    p_allow = sub.add_parser("allow", help="Expose a container port through UFW + nftables")
    p_allow.add_argument(
        "--from",
        dest="source",
        default="any",
        help="Optional allowed source IP/CIDR (default: any)",
    )
    p_allow.add_argument("instance", help="Container name or ID")
    p_allow.add_argument("port", nargs="?", default="", help="Container port, e.g. 80 or 80/tcp")
    p_allow.add_argument("network", nargs="?", default="", help="Optional Kiri network name")

    p_del = sub.add_parser("delete", help="Delete allowed rule(s)")
    p_del_sub = p_del.add_subparsers(dest="delete_action", required=True)
    p_del_allow = p_del_sub.add_parser("allow", help="Delete allow rule(s) for a container")
    p_del_allow.add_argument(
        "--from",
        dest="source",
        default="",
        help="Optional source IP/CIDR filter (omit to delete all matching sources)",
    )
    p_del_allow.add_argument("instance", help="Container name or ID")
    p_del_allow.add_argument("port", nargs="?", default="", help="Container port")
    p_del_allow.add_argument("network", nargs="?", default="", help="Optional Kiri network name")

    p_raw = sub.add_parser("raw-command", help="Pass raw arguments to ufw")
    p_raw.add_argument("ufw_args", nargs=argparse.REMAINDER)

    p_service = sub.add_parser("service", help="Swarm service commands (unsupported in Kiri)")
    p_service.add_argument("ignored", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 13):
        raise UfwKiriError(
            f"ufw-kiri requires Python 3.13+, found {sys.version.split()[0]}."
        )

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "service":
        raise UfwKiriError("Kiri does not support Docker Swarm services.")

    require_root()
    kiri = KiriClient(args.socket)

    dispatch = {
        "install": cmd_install,
        "check": cmd_check,
        "install-service": cmd_install_service,
        "uninstall": cmd_uninstall,
        "status": cmd_status,
        "sync": cmd_sync,
        "apply-nft": cmd_apply_nft,
        "reload": cmd_reload,
        "list": cmd_list,
        "allow": cmd_allow,
    }

    if args.command == "delete":
        return cmd_delete_allow(args, kiri)
    if args.command == "raw-command":
        proc = run_cmd(["ufw", *args.ufw_args], check=False)
        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        return proc.returncode

    return dispatch[args.command](args, kiri)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except UfwKiriError as exc:
        err(f"ERROR: {exc}")
        raise SystemExit(1)
