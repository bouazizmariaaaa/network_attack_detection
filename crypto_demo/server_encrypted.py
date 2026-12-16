#Serveur TCP chiffré avec AES 128
import socket
from crypto_utils import decrypt

HOST = "0.0.0.0"
PORT = 9998

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[Serveur chiffré] En écoute sur {PORT}...")
        conn, addr = s.accept()
        with conn:
            print(f"[Serveur chiffré] Connexion de {addr}")
            data = conn.recv(1024)
            message = decrypt(data)
            print(f"[Serveur chiffré] Message déchiffré : {message}")
            conn.sendall(b"Message bien recu (chiffre)")

if __name__ == "__main__":
    main()
