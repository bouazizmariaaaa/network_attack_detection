
import socket
import ssl
import sys

SERVER_IP = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.104"
PORT = 9997

def main():
    contexte = ssl.create_default_context(cafile="server.crt")
    with socket.create_connection((SERVER_IP, PORT)) as s:
        with contexte.wrap_socket(s, server_hostname=SERVER_IP) as tls:
            print(f"[Client TLS] Connecté en {tls.version()}, certificat vérifié")
            message = "mot_de_passe_secret=admin123"
            tls.sendall(message.encode())
            print(f"[Client TLS] Message envoyé : {message}")
            print(f"[Client TLS] Réponse du serveur : {tls.recv(1024).decode()}")

if __name__ == "__main__":
    main()
