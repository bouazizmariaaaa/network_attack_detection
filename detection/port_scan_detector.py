import argparse
import time
from collections import defaultdict
from scapy.all import sniff, TCP, IP
from logger import log_alert

tracker = defaultdict(list)
last_alert = {}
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
