# Détection d'attaques réseau

Dans ce projet, on attaque notre propre réseau de test, puis on essaie de repérer les attaques et de s'en protéger. Trois attaques y sont présentes : un scan de ports, de l'ARP spoofing et l'écoute du trafic (sniffing). On termine avec TLS pour protéger les échanges.

## Le labo

On utilise deux machines virtuelles sur un réseau privé VirtualBox (192.168.56.0/24) :

- Kali (192.168.56.105) joue l'attaquant, avec nmap et arpspoof.
- Ubuntu (192.168.56.104) joue la victime. C'est là où tournent des détecteurs en Python (scapy), le pare-feu iptables et tcpdump pour enregistrer le trafic.

*Schéma du labo :*

![Schéma du labo](docs/schema.png)


## 1. Le scan de ports

**L'attaque depuis Kali :** on lance `nmap -sS -p 1-1000 192.168.56.104`. nmap teste les 1000 premiers ports de la victime. Il n'en trouve qu'un ouvert, le port 22 (SSH). Sans protection, le scan dure 5 secondes. La capture est dans `captures/scan_nmap.pcap`.

*nmap sans protection :*

![nmap sans protection](docs/captures_ecran/02_nmap_sans_protection.png)

**La détection :** le script `detection/port_scan_detector.py` surveille les demandes de connexion (paquets SYN). Si une même adresse essaie 15 ports différents en 5 secondes, il lance une alerte. Pendant le scan, il a vu passer plus de 800 ports différents en 5 secondes et a lancé l'alerte.

*Alerte du détecteur :*

![Alerte du détecteur](docs/captures_ecran/03_alerte_scan.png)

**La protection :** le script `countermeasures/iptables_rules.sh` limite le nombre de nouvelles connexions qu'une même adresse peut avoir : 3 par minute sur SSH et 20 par minute sur les autres ports. Les connexions déjà ouvertes ne sont pas touchées, donc on ne se coupe pas soi-même.

Avec cette règle, le même scan dure entre 80 et 170 secondes selon les essais (nmap adapte sa vitesse), soit 16 à 33 fois plus longtemps. iptables a jeté environ 2000 paquets. nmap ne reçoit plus de réponses, croit que le réseau perd des paquets et se met à ralentir tout seul. La capture est dans `captures/scan_nmap_protege.pcap`.

*iptables et nmap avec protection :*

![iptables](docs/captures_ecran/04_iptables_status.png)
![nmap avec protection](docs/captures_ecran/05_nmap_avec_protection.png)

Cette protection ralentit l'attaquant mais ne l'arrête pas. Un scan très lent passerait aussi sous le seuil du détecteur.

## 2. L'ARP spoofing

**L'attaque :** sur un réseau local, les machines retrouvent la carte réseau d'une adresse IP grâce au protocole ARP. Ce protocole ne vérifie rien : n'importe qui peut prétendre être quelqu'un d'autre. Depuis Kali, on lance `sudo arpspoof -i eth1 -t 192.168.56.104 192.168.56.1`. On dit ainsi à Ubuntu que l'adresse 192.168.56.1 correspond à la carte de Kali. Si ça marche, le trafic de la victime passerait par l'attaquant. La capture est dans `captures/arp_spoofing.pcap`.

*Cache ARP pendant l'attaque :*

![Cache ARP pendant l'attaque](docs/captures_ecran/07_ip_neigh.png)

**La détection :** le script `detection/arp_spoof_detector.py` cherche quelle MAC va avec quelle IP. Quand une IP connue apparaît avec une autre MAC, il lance une alerte. Ici, il a vu que 192.168.56.1 passait de `0a:00:27:00:00:0b` (la vraie) à `08:00:27:23:a2:db` (celle de Kali).

*Alerte ARP :*

![Alerte ARP](docs/captures_ecran/06_arp_alerte.png)

Le détecteur doit avoir vu la vraie adresse avant l'attaque pour pouvoir comparer. Et il se contente de prévenir : il ne bloque rien.

## 3. Le sniffing

On envoie le même message, `mot_de_passe_secret=admin123`, entre deux petits programmes Python, de trois façons : en clair, chiffré avec AES-128, puis avec TLS.

**En clair :** dans la capture (`captures/sniffing_clear.pcap`), on lit le mot de passe tel quel.

**Avec AES-128 :** dans la capture chiffrée (`captures/sniffing_encrypted.pcap`), on ne voit que 48 octets illisibles. Mais cette version a des défauts : la clé est écrite dans le code, la réponse du serveur reste en clair et rien ne prouve qu'on parle au bon serveur.

**Avec TLS :** on a créé un certificat pour le serveur avec `openssl`, et le client ne se connecte que s'il reconnaît ce certificat. Les clés de chiffrement sont échangées automatiquement au début de la connexion, donc plus de clé dans le code, et la réponse du serveur est chiffrée elle aussi. La capture (`captures/sniffing_tls.pcap`) montre une connexion en TLS 1.3 : 15 paquets, dont la poignée de main du début, puis le message dans un paquet de 50 octets. Le mot de passe n'apparaît nulle part. Si le serveur présente un autre certificat, le client refuse de se connecter.

Il a fallu ouvrir le port 9997 dans le pare-feu UFW, seulement pour l'IP de Kali. Le certificat est auto-signé, donc seul notre client le reconnaît. La clé privée du serveur (`server.key`) n'est pas dans le dépôt.

*Clair, AES et TLS :*

![Clair, AES et TLS](docs/captures_ecran/08_clair_vs_chiffre.png)

## Conclusion

Les détecteurs repèrent bien les deux attaques réseau, mais ils ne font que prévenir. iptables ralentit fortement le scan sans le bloquer, et TLS protège le contenu des messages sans empêcher les autres attaques. Aucune de ces mesures ne suffit seule : il faut les combiner.

## Utilisation

```bash
sudo apt install python3-scapy
sudo python3 detection/port_scan_detector.py
sudo python3 detection/arp_spoof_detector.py
sudo ./countermeasures/iptables_rules.sh apply   # ou remove / status
```

Les alertes sont enregistrées dans `detection.log`.

Pour la démo TLS, on crée d'abord un certificat dans `crypto_demo/` :

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt -days 365 \
  -subj "/CN=192.168.56.104" -addext "subjectAltName=IP:192.168.56.104"
python3 server_tls.py      # sur la victime
python3 client_tls.py      # sur l'attaquant (il lui faut server.crt)
```
