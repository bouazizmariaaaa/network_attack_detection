# Détection d'attaques réseau

## Lab
- **Kali** (192.168.56.105) : attaquant (nmap, arpspoof)
- **Ubuntu** (192.168.56.104) : victime, détecteurs, pare-feu

## Contenu
| Dossier | Rôle |
|---|---|
| `detection/` | Détecteurs Python (scapy) : scan de ports et ARP spoofing |
| `countermeasures/` | Règles iptables : limitation de débit |
| `crypto_demo/` | Démo clair contre AES-128 |
| `captures/` | Preuves au format pcap |
| `docs/` | Rapport et schémas |

## Utilisation
    sudo apt install python3-scapy
    sudo python3 detection/port_scan_detector.py
    sudo python3 detection/arp_spoof_detector.py
    sudo ./countermeasures/iptables_rules.sh apply   # ou remove / status

## Résultat clé
Scan nmap de 1000 ports : 5 s sans protection, 170 s avec limitation iptables.
