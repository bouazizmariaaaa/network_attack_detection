from scapy.all import sniff, TCP, IP
from collections import defaultdict
from datetime import datetime
import time

PORT_THRESHOLD = 15      
TIME_WINDOW = 5          

scan_tracker = defaultdict(list)
alerted_ips = set()


def log_alert(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"
    print(line)
    with open("detection.log", "a") as f:
        f.write(line + "\n")


def analyze_packet(packet):
    if packet.haslayer(TCP) and packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        now = time.time()
        scan_tracker[src_ip].append((dst_port, now))
        scan_tracker[src_ip] = [
            (port, t) for port, t in scan_tracker[src_ip]
            if now - t <= TIME_WINDOW
        ]

        distinct_ports = {port for port, t in scan_tracker[src_ip]}

        if len(distinct_ports) >= PORT_THRESHOLD and src_ip not in alerted_ips:
            log_alert(
                f"ALERTE SCAN DE PORTS - IP source: {src_ip} - "
                f"{len(distinct_ports)} ports différents en {TIME_WINDOW}s"
            )
            alerted_ips.add(src_ip)
            scan_tracker[src_ip] = []


def main():
    print("Détecteur de scan de ports démarré. Ctrl+C pour arrêter.")
    print(f"Seuil : {PORT_THRESHOLD} ports différents en {TIME_WINDOW}s\n")
    try:
        sniff(iface="enp0s3", filter="tcp", prn=analyze_packet, store=False)
    except KeyboardInterrupt:
        print("\nArrêt du détecteur.")


if __name__ == "__main__":
    main()
