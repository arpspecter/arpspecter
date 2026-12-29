<p align="center">
  <img src="assets/logo.jpg" alt="arpspecter" width="420">
</p>

# arpspecter

Ferramenta de laboratório para estudar ARP/NDP spoofing na própria rede.
Menu interativo, scan de hosts, modos `cut` e `sniff`, IPv4 e IPv6.

Feita pra rodar em ambiente controlado, com dispositivos seus. Não use
em rede de terceiros.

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
