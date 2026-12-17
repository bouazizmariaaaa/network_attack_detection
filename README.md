*Détection d'attaques réseau :*

Dans ce projet, on attaque notre propre réseau de test, puis on essaie de repérer les attaques et de s'en protéger. trois attaques y sont presantes : un scan de ports, de l'ARP spoofing et l'écoute du trafic (sniffing).

*Le labo :*

On utilise deux machines virtuelles sur un réseau privé VirtualBox (192.168.56.0/24) :

Kali (192.168.56.105) joue l'attaquant, avec nmap et arpspoof.
Ubuntu (192.168.56.104) joue la victime. C'est là ou tournent des détecteurs en Python (scapy), le pare-feu iptables et tcpdump pour enregistrer le trafic.

*Schéma du labo :*

*1. Le scan de ports*

L'attaque depuis Kali : on lance nmap -sS -p 1-1000 192.168.56.104. nmap teste les 1000 premiers ports de la victime. Il n'en trouve qu'un ouvert, le port 22 (SSH). Sans protection, le scan dure 5 secondes. La capture est dans captures/scan_nmap.pcap.

*nmap sans protection :*

La détection : le script detection/port_scan_detector.py surveille les demandes de connexion (paquets SYN). Si une même adresse essaie 15 ports différents en 5 secondes, il lance une alerte. Pendant le scan, il a vu passer 650 ports différents en 5 secondes et a lancé l'alerte.

*Alerte du détecteur*

La protection : Le script countermeasures/iptables_rules.sh limite le nombre de nouvelles connexions qu'une même adresse peut avoir : 3 par minute sur SSH et 20 par minute sur les autres ports. Les connexions déjà ouvertes ne sont pas touchées, donc on ne se coupe pas soi-même.

Avec cette règle, le même scan dure 170 secondes, soit environ 33 fois plus longtemps. iptables a jeté 1987 paquets. nmap ne reçoit plus de réponses, croit que le réseau perd des paquets et se met à ralentir tout seul. 

*iptables nmap avec protection*

Cette protection ralentit l'attaquant mais ne l'arrête pas. Un scan très lent passerait aussi sous le seuil du détecteur.

*2. L'ARP spoofing*

L'attaque se fait sur un réseau local, les machines retrouvent la carte réseau d'une adresse IP grâce au protocole ARP. Ce protocole ne vérifie rien : n'importe qui peut prétendre être quelqu'un d'autre. Depuis Kali, on lance sudo arpspoof -i eth1 -t 192.168.56.104 192.168.56.1. On dit ainsi à Ubuntu que l'adresse 192.168.56.1 correspond à la carte de Kali. Si ça marche, le trafic de la victime passerait par l'attaquant.

*Cache ARP pendant l'attaque*

La détection du script cherche quelle MAC va avec quelle IP. Quand une IP connue apparaît avec une autre MAC, il lance une alerte. Ici, il a vu que 192.168.56.1 passait de 0a:00:27:00:00:0b (la vraie) à 08:00:27:23:a2:db (celle de Kali).

*Alerte ARP*

Le détecteur doit avoir vu la vraie adresse avant l'attaque pour pouvoir comparer. Et il se contente de prévenir : il ne bloque rien.

*3. Le sniffing*

On envoie le même message, mot_de_passe_secret=admin123, entre deux petits programmes Python. Une fois en clair, une fois chiffré avec AES-128.

Dans la capture en clair (captures/sniffing_clear.pcap), on lit le mot de passe tel quel. Dans la capture chiffrée (captures/sniffing_encrypted.pcap), on ne voit que 48 octets illisibles.

*Conclusion*

Les détecteurs repèrent bien les deux attaques réseau, mais ils ne font que prévenir. iptables ralentit fortement le scan sans le bloquer, et le chiffrement protège le contenu des messages mais pas contre le reste. Aucune de ces mesures ne suffit seule : il faut les combiner.

Utilisation
bash
sudo apt install python3-scapy
sudo python3 detection/port_scan_detector.py
sudo python3 detection/arp_spoof_detector.py
sudo ./countermeasures/iptables_rules.sh apply   # ou remove / status

Les alertes sont enregistrées dans detection.log.
