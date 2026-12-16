import socket

HOST = "0.0.0.0"
PORT = 9999

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[Serveur clair] En écoute sur {PORT}...")
        conn, addr = s.accept()
        with conn:
            print(f"[Serveur clair] Connexion de {addr}")
            data = conn.recv(1024)
            print(f"[Serveur clair] Message reçu : {data.decode()}")
            conn.sendall(b"Message bien recu")

if __name__ == "__main__":
    main()
