# Changelog

## 5.2.5

- Scan de hosts com ARP sweep e vizinhos NDP, com identificação de vendor
- Modos `cut` e `sniff` para IPv4, IPv6 ou ambos
- Regras de DROP no `FORWARD` via iptables/ip6tables
- Loop reativo respondendo ARP/NS pelo gateway
- Restauração de caches, regras e `ip_forward` ao encerrar
- `--purge` para limpar regras órfãs de execuções anteriores
