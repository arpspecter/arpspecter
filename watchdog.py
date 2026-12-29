#!/usr/bin/env python3
"""Watchdog somente leitura para o Arpspecter.

Rode em OUTRO terminal, enquanto o Arpspecter (cut/ambos) está ativo.
Ele NÃO envia pacotes, NÃO altera firewall/forward/cache: só observa e
registra o que muda com o tempo, para descobrir por que o efeito para.

Exemplo:
  sudo python3 arpspecter_watchdog.py --iface wlan0 \
      --target-ip 192.168.1.50 --target-mac aa:bb:cc:dd:ee:ff \
      --gateway-ip 192.168.1.1 --gateway-mac 11:22:33:44:55:66

Saída: uma linha de resumo por ciclo + linhas [ALERTA] quando algo muda.
Ao final, mande o arquivo de log de volta para análise.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import os
import re
import signal
import subprocess
import sys
import threading
import time

STOP = threading.Event()


def now() -> str:
    return dt.datetime.now().strftime("%H:%M:%S")


class Logger:
    def __init__(self, path: str | None) -> None:
        self.fh = open(path, "a", encoding="utf-8") if path else None
        self.lock = threading.Lock()

    def log(self, msg: str) -> None:
        line = f"[{now()}] {msg}"
        with self.lock:
            print(line, flush=True)
            if self.fh:
                self.fh.write(line + "\n")
                self.fh.flush()

    def alert(self, msg: str) -> None:
        self.log(f"[ALERTA] {msg}")


def read_file(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return "?"


def run(cmd: list[str], timeout: float = 5.0) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return out.stdout.decode(errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return ""


def forwards() -> tuple[str, str]:
    return (
        read_file("/proc/sys/net/ipv4/ip_forward"),
        read_file("/proc/sys/net/ipv6/conf/all/forwarding"),
    )


def arpspecter_processes() -> list[str]:
    out = run(["pgrep", "-fa", "arpspecter"])
    me = str(os.getpid())
    lines = []
    for line in out.splitlines():
        pid = line.split(None, 1)[0] if line.split() else ""
        if pid != me and "watchdog" not in line:
            lines.append(line.strip())
    return lines


def drop_rules(ipv6: bool) -> list[tuple[int, int, str]]:
    """Regras FORWARD com comentário arpspecter: (pkts, bytes, regra)."""
    binary = "ip6tables-save" if ipv6 else "iptables-save"
    out = run([binary, "-c"])
    rules = []
    for line in out.splitlines():
        if "--comment arpspecter" not in line and '--comment "arpspecter"' not in line:
            continue
        if " FORWARD " not in line and not line.startswith("["):
            continue
        m = re.match(r"\[(\d+):(\d+)\]\s+(.*)", line)
        if m:
            rules.append((int(m.group(1)), int(m.group(2)), m.group(3)))
        else:
            rules.append((-1, -1, line))
    return rules


def neighbors(iface: str) -> list[dict[str, str]]:
    out = run(["ip", "neigh", "show", "dev", iface])
    entries = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        entry = {"ip": parts[0].split("%")[0], "mac": "", "state": parts[-1]}
        if "lladdr" in parts:
            i = parts.index("lladdr")
            if i + 1 < len(parts):
                entry["mac"] = parts[i + 1].lower()
        entries.append(entry)
    return entries


def iface_stats(iface: str) -> tuple[str, int, int]:
    base = f"/sys/class/net/{iface}"
    oper = read_file(f"{base}/operstate")

    def num(name: str) -> int:
        try:
            return int(read_file(f"{base}/statistics/{name}"))
        except ValueError:
            return -1

    return oper, num("rx_packets"), num("tx_packets")


class Capture(threading.Thread):
    """tcpdump somente leitura: conta ARP/NDP/RA relevantes por ciclo."""

    def __init__(self, iface: str, log: Logger, target_mac: str,
                 gateway_ip: str, gateway_mac: str) -> None:
        super().__init__(daemon=True, name="watchdog-capture")
        self.iface = iface
        self.log = log
        self.target_mac = target_mac.lower()
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.lower()
        self.counts: collections.Counter[str] = collections.Counter()
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.available = True

    def bump(self, key: str) -> None:
        with self.lock:
            self.counts[key] += 1

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            snap = dict(self.counts)
            self.counts.clear()
            return snap

    def run(self) -> None:  # noqa: C901 - parser de linhas do tcpdump
        cmd = [
            "tcpdump", "-i", self.iface, "-n", "-l", "-v", "-e",
            "arp or icmp6",
        ]
        try:
            self.proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, errors="replace",
            )
        except OSError as exc:
            self.available = False
            self.log.alert(f"tcpdump indisponível ({exc}); seguindo sem captura")
            return
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            if STOP.is_set():
                break
            low = line.lower()
            # Hop limit dos Neighbor Advertisement (o suspeito principal)
            if "neighbor advertisement" in low:
                m = re.search(r"hlim (\d+)", low)
                hlim = m.group(1) if m else "?"
                self.bump(f"na_hlim_{hlim}")
                if hlim != "255":
                    self.bump("na_hlim_errado")
            elif "neighbor solicitation" in low:
                self.bump("ns")
                if self.target_mac and self.target_mac in low:
                    self.bump("ns_do_alvo")
            elif "router advertisement" in low:
                self.bump("ra")
                self.log.alert(f"Router Advertisement visto: {line.strip()[:160]}")
            elif "arp, reply" in low:
                self.bump("arp_reply")
                if self.gateway_ip and f"{self.gateway_ip} is-at" in low:
                    if self.gateway_mac and self.gateway_mac in low:
                        self.bump("arp_reply_gateway_legitimo")
                        self.log.alert(
                            "ARP reply LEGÍTIMO do gateway visto "
                            f"({self.gateway_ip} is-at {self.gateway_mac})"
                        )
                    else:
                        self.bump("arp_reply_gateway_spoof")
            elif "arp, request" in low:
                self.bump("arp_request")
                if self.target_mac and self.target_mac in low:
                    self.bump("arp_request_do_alvo")

    def close(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


def main() -> int:
    ap = argparse.ArgumentParser(description="Watchdog somente leitura do Arpspecter")
    ap.add_argument("--iface", required=True, help="interface do ataque (ex.: wlan0)")
    ap.add_argument("--target-ip", default="")
    ap.add_argument("--target-mac", default="")
    ap.add_argument("--gateway-ip", default="")
    ap.add_argument("--gateway-mac", default="")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--expect-forward", default="0",
                    help="valor esperado do ip_forward no cut (default 0)")
    ap.add_argument("--log", default="arpspecter_watchdog.log")
    ap.add_argument("--no-capture", action="store_true",
                    help="não usar tcpdump (só estado do sistema)")
    ap.add_argument("--once", action="store_true", help="um ciclo só e sai")
    args = ap.parse_args()

    log = Logger(args.log)
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())

    log.log(
        f"watchdog iniciado iface={args.iface} alvo={args.target_ip}/"
        f"{args.target_mac} gateway={args.gateway_ip}/{args.gateway_mac} "
        f"intervalo={args.interval}s (somente leitura)"
    )
    if os.geteuid() != 0:
        log.alert("sem root: iptables-save/tcpdump podem vir vazios; "
                  "rode com sudo para o diagnóstico completo")

    cap = None
    if not args.no_capture:
        cap = Capture(args.iface, log, args.target_mac,
                      args.gateway_ip, args.gateway_mac)
        cap.start()

    prev: dict[str, object] = {}
    cycle = 0
    while not STOP.is_set():
        cycle += 1
        fwd4, fwd6 = forwards()
        procs = arpspecter_processes()
        rules4 = drop_rules(False)
        rules6 = drop_rules(True)
        pkts4 = sum(r[0] for r in rules4 if r[0] >= 0)
        pkts6 = sum(r[0] for r in rules6 if r[0] >= 0)
        oper, rx, tx = iface_stats(args.iface)
        neigh = neighbors(args.iface)
        target_entries = [e for e in neigh
                          if e["ip"] == args.target_ip
                          or (args.target_mac and e["mac"] == args.target_mac.lower())]
        gateway_entries = [e for e in neigh if e["ip"] == args.gateway_ip]
        cap_counts = cap.snapshot() if cap else {}

        state = {
            "fwd": (fwd4, fwd6),
            "procs": len(procs),
            "rules": (len(rules4), len(rules6)),
            "oper": oper,
            "target": sorted((e["ip"], e["mac"], e["state"]) for e in target_entries),
            "gateway": sorted((e["ip"], e["mac"], e["state"]) for e in gateway_entries),
        }

        log.log(
            f"ciclo {cycle}: forward v4={fwd4} v6={fwd6} | processos={len(procs)} | "
            f"regras DROP v4={len(rules4)} ({pkts4} pkts) v6={len(rules6)} "
            f"({pkts6} pkts) | iface {oper} rx={rx} tx={tx} | "
            f"alvo_neigh={state['target']} gw_neigh={state['gateway']} | "
            f"captura={cap_counts or '-'}"
        )

        if prev:
            if state["fwd"] != prev["fwd"]:
                log.alert(f"ip_forward mudou: {prev['fwd']} -> {state['fwd']}")
            if fwd4 != args.expect_forward or fwd6 != args.expect_forward:
                log.alert(f"ip_forward fora do esperado ({args.expect_forward}): "
                          f"v4={fwd4} v6={fwd6} — cut pode ter virado sniff")
            if state["rules"] != prev["rules"]:
                log.alert(f"quantidade de regras DROP mudou: "
                          f"{prev['rules']} -> {state['rules']}")
            if state["procs"] != prev["procs"]:
                log.alert(f"processos arpspecter: {prev['procs']} -> {state['procs']}")
            if state["target"] != prev["target"]:
                log.alert(f"vizinho do alvo mudou: {prev['target']} -> {state['target']}")
            if state["gateway"] != prev["gateway"]:
                log.alert(f"vizinho do gateway mudou: "
                          f"{prev['gateway']} -> {state['gateway']}")
            if state["oper"] != prev["oper"]:
                log.alert(f"interface {args.iface}: {prev['oper']} -> {state['oper']}")
        if cap_counts.get("na_hlim_errado"):
            log.alert(f"{cap_counts['na_hlim_errado']} NA com hlim != 255 neste "
                      "ciclo — pilha conforme descarta; IPv6 não envenenado")

        prev = state
        if args.once:
            break
        STOP.wait(args.interval)

    if cap:
        cap.close()
    log.log("watchdog encerrado")
    return 0


if __name__ == "__main__":
    sys.exit(main())
