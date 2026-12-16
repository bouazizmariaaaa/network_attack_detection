cat > detection/logger.py <<'EOF'
from datetime import datetime
import os

LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detection.log")
def log_alert(message: str) -> None:
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {message}"
    print(line, flush=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")
EOF

cat > detection/port_scan_detector.py <<'EOF'
"""Détecteur de scan de ports : beaucoup de ports distincts visés par une même IP.
On ne compte que les SYN purs (début de connexion), pas les réponses SYN/ACK.
Usage : sudo python3 detection/port_scan_detector.py [-i enp0s3] [-n 15] [-w 5]
"""
import argparse
import time
from collections import defaultdict
from scapy.all import sniff, TCP, IP
from logger import log_alert

tracker = defaultdict(list)   # ip -> [(port, t)]
last_alert = {}               # ip -> t (ré-alerte possible après la fenêtre)
THRESHOLD, WINDOW = 15, 5


def analyze_packet(packet):
    if not (packet.haslayer(TCP) and packet.haslayer(IP)):
        return
    if packet[TCP].flags & 0x12 != 0x02:   # SYN sans ACK
        return
    src, port, now = packet[IP].src, packet[TCP].dport, time.time()
    tracker[src] = [(p, t) for p, t in tracker[src] if now - t <= WINDOW] + [(port, now)]
    ports = {p for p, _ in tracker[src]}
    if len(ports) >= THRESHOLD and now - last_alert.get(src, 0) > WINDOW:
        log_alert(f"ALERTE SCAN DE PORTS - source {src} - {len(ports)} ports distincts en {WINDOW}s")
        last_alert[src] = now


def main():
    global THRESHOLD, WINDOW
    p = argparse.ArgumentParser()
    p.add_argument("-i", "--iface", default="enp0s3")
    p.add_argument("-n", "--threshold", type=int, default=THRESHOLD)
    p.add_argument("-w", "--window", type=int, default=WINDOW)
    a = p.parse_args()
    THRESHOLD, WINDOW = a.threshold, a.window
    print(f"Détecteur de scan sur {a.iface} : {THRESHOLD} ports / {WINDOW}s. Ctrl+C pour arrêter.")
    try:
        sniff(iface=a.iface, filter="tcp", prn=analyze_packet, store=False)
    except KeyboardInterrupt:
        print("\nArrêt.")


if __name__ == "__main__":
    main()
EOF

cat > detection/arp_spoof_detector.py <<'EOF'
"""Détecteur d'ARP spoofing : une même IP annoncée par deux MAC différentes.
Usage : sudo python3 detection/arp_spoof_detector.py [-i enp0s3]
"""
import argparse
from scapy.all import sniff, ARP
from logger import log_alert

ip_mac_table = {}


def analyze_packet(packet):
    # op 1 = requête, op 2 = réponse : un spoof peut utiliser les deux
    if not packet.haslayer(ARP) or packet[ARP].op not in (1, 2):
        return
    ip, mac = packet[ARP].psrc, packet[ARP].hwsrc
    if ip == "0.0.0.0":  # ARP probe, sans intérêt
        return
    known = ip_mac_table.get(ip)
    if known is None:
        ip_mac_table[ip] = mac
    elif known != mac:
        log_alert(f"ALERTE ARP SPOOFING - {ip} était {known}, annoncée maintenant par {mac}")
        ip_mac_table[ip] = mac  # évite de répéter l'alerte à chaque paquet


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-i", "--iface", default="enp0s3")
    a = p.parse_args()
    print(f"Détecteur ARP sur {a.iface}. Ctrl+C pour arrêter.")
    try:
        sniff(iface=a.iface, filter="arp", prn=analyze_packet, store=False)
    except KeyboardInterrupt:
        print("\nArrêt.")


if __name__ == "__main__":
    main()
EOF
