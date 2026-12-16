#Client TCP chiffré avec AES 128
import socket
from crypto_utils import encrypt

SERVER_IP = "192.168.56.104"
PORT = 9998

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_IP, PORT))
        message = "mot_de_passe_secret=admin123"
        encrypted = encrypt(message)
        s.sendall(encrypted)
        print(f"[Client chiffré] Message chiffré envoyé ({len(encrypted)} octets)")
        response = s.recv(1024)
        print(f"[Client chiffré] Réponse du serveur : {response.decode()}")

if __name__ == "__main__":
    main()
