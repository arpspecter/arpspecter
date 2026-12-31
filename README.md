<p align="center">
  <img src="assets/logo.jpg" alt="arpspecter" width="420">
</p>

# arpspecter

[![CI](https://github.com/arpspecter/arpspecter/actions/workflows/ci.yml/badge.svg)](https://github.com/arpspecter/arpspecter/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)
![Versão](https://img.shields.io/badge/vers%C3%A3o-5.2.5-cyan)

[English](#english) · [Português](#arpspecter)

Controle quem usa a sua rede: veja os dispositivos conectados, corte ou
monitore um específico. Menu interativo, scan de hosts, modos `cut` e
`sniff`, IPv4 e IPv6 — inclusive o IPv6 que as ferramentas antigas não
alcançam.

Use na sua rede, com dispositivos seus.

## O que dá pra fazer

- Ver os dispositivos da rede com IP, MAC, nome e fabricante
- Cortar a internet de um aparelho específico
- Monitorar o tráfego de um aparelho
- Funciona em IPv4 e IPv6 ao mesmo tempo
- Ao sair, restaura caches, regras e forwarding

## Requisitos

- Linux
- Python 3.10+
- root (mexe em iptables e `ip_forward`)
- scapy

```bash
pip install scapy
```

## Uso

```bash
sudo python3 arpspecter.py
```

![Menu do arpspecter no terminal](assets/terminal.png)

1. Detecta a interface
2. Escaneia a rede
3. Escolhe o alvo, o modo (`cut`/`sniff`) e o protocolo (`4`/`6`/`ambos`)
4. Ctrl+C encerra e restaura os caches ARP/NDP, as regras de firewall
   e o `ip_forward`

Para limpar regras que sobraram de uma execução anterior:

```bash
sudo python3 arpspecter.py --purge
```


## Notas

- Interface precisa ser L2 (Ethernet ou Wi-Fi). VPN/túnel não serve.
- O modo `cut` desliga o forwarding e instala DROP no `FORWARD`.
- O modo `sniff` mantém o forwarding ligado.
- Ao sair, ele tenta deixar a rede do jeito que encontrou.

---

## English

Control who uses your network: see the connected devices, cut or monitor
a specific one. Interactive menu, host scanning, `cut` and `sniff` modes,
IPv4 and IPv6 — including the IPv6 that older tools cannot reach.

For your own network and devices.

### What you can do

- See network devices with IP, MAC, name and vendor
- Cut internet access for a specific device
- Monitor a device's traffic
- Works on IPv4 and IPv6 at the same time
- On exit, restores caches, rules and forwarding

### Requirements

- Linux
- Python 3.10+
- root (it touches iptables and `ip_forward`)
- scapy

```bash
pip install scapy
```

### Usage

```bash
sudo python3 arpspecter.py
```

1. Detect the interface
2. Scan the network
3. Pick the target, the mode (`cut`/`sniff`) and the protocol
   (`4`/`6`/`ambos`)
4. Ctrl+C stops and restores the ARP/NDP caches, the firewall rules
   and `ip_forward`

To clean up rules left over from a previous run:

```bash
sudo python3 arpspecter.py --purge
```

### Notes

- The interface must be L2 (Ethernet or Wi-Fi). VPN/tunnels will not work.
- `cut` mode disables forwarding and installs DROP rules on `FORWARD`.
- `sniff` mode keeps forwarding on.
- On exit, it tries to leave the network as it found it.
