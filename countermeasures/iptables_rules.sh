#!/bin/bash
# Contre-mesures : limitation de débit (anti brute-force SSH / anti scan massif).
# Idempotent : utilise une chaîne dédiée LAB_PROTECT, ne touche pas aux règles UFW/Docker.
# Usage : sudo ./iptables_rules.sh [apply|remove|status]
CHAIN=LAB_PROTECT

remove() {
  iptables -D INPUT -j $CHAIN 2>/dev/null
  iptables -F $CHAIN 2>/dev/null
  iptables -X $CHAIN 2>/dev/null
  return 0
}

apply() {
  remove
  iptables -N $CHAIN
  # 1. Ne jamais couper les connexions déjà établies (ta session SSH actuelle)
  iptables -A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  iptables -A $CHAIN -i lo -j RETURN
  # 2. SSH : 3 nouvelles connexions/min max PAR IP SOURCE, le reste est jeté
  iptables -A $CHAIN -p tcp --dport 22 -m conntrack --ctstate NEW \
           -m hashlimit --hashlimit-name ssh --hashlimit-mode srcip \
           --hashlimit-above 3/min --hashlimit-burst 3 -j DROP
  # 3. Autres ports TCP : 20 nouvelles connexions/min par IP source -> ralentit nmap
  iptables -A $CHAIN -p tcp ! --dport 22 -m conntrack --ctstate NEW \
           -m hashlimit --hashlimit-name tcpnew --hashlimit-mode srcip \
           --hashlimit-above 20/min --hashlimit-burst 10 -j DROP
  iptables -A $CHAIN -j RETURN
  # En tête de INPUT, avant UFW
  iptables -I INPUT 1 -j $CHAIN
}

case "${1:-apply}" in
  apply)  apply; echo "Règles appliquées :"; iptables -L $CHAIN -n -v ;;
  remove) remove; echo "Règles LAB_PROTECT supprimées." ;;
  status) iptables -L $CHAIN -n -v ;;
  *) echo "Usage: $0 [apply|remove|status]"; exit 1 ;;
esac
