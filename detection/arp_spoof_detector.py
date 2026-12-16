from scapy.all import sniff, ARP
from datetime import datetime

ip_mac_table = {}
INTERFACE = "enp0s3" 

def log_alert(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"
    print(line)
    with open("detection.log", "a") as f:
        f.write(line + "\n")


def analyze_packet(packet):
    if packet.haslayer(ARP) and packet[ARP].op == 2:  
        sender_ip = packet[ARP].psrc
        sender_mac = packet[ARP].hwsrc

        if sender_ip in ip_mac_table:
            known_mac = ip_mac_table[sender_ip]
            if known_mac != sender_mac:
                log_alert(
                    f"ALERTE ARP SPOOFING - L'IP {sender_ip} est associée à "
                    f"deux MAC différentes : {known_mac} puis {sender_mac}"
                )
        else:
            ip_mac_table[sender_ip] = sender_mac


def main():
    print("Détecteur d'ARP spoofing démarré. Ctrl+C pour arrêter.")
    try:
        sniff(iface=INTERFACE, filter="arp", prn=analyze_packet, store=False)
    except KeyboardInterrupt:
        print("\nArrêt du détecteur.")


if __name__ == "__main__":
    main()
