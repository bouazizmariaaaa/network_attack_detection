# Contre-mesures réseau testées dans ce labo.
echo "=== Application des règles de protection ==="

#Limiter le débit de connexions SSH (anti brute-force / anti-scan agressif)
sudo iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m limit --limit 3/min --limit-burst 3 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -j DROP

#Limiter le taux de nouvelles connexions entrantes globalement
#ralentit fortement un scan de ports massif type nmap
sudo iptables -A INPUT -p tcp -m conntrack --ctstate NEW -m limit --limit 20/min --limit-burst 10 -j ACCEPT
sudo iptables -A INPUT -p tcp -m conntrack --ctstate NEW -j DROP

echo "=== Règles appliquées ==="
sudo iptables -L -n -v
