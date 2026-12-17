import socket
import ssl

HOST = "0.0.0.0"
PORT = 9997

def main():
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexte.load_cert_chain("server.crt", "server.key")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[Serveur TLS] En écoute sur {PORT}...")
        with contexte.wrap_socket(s, server_side=True) as tls:
            conn, addr = tls.accept()
            with conn:
                print(f"[Serveur TLS] Connexion de {addr} ({conn.version()})")
                data = conn.recv(1024)
                print(f"[Serveur TLS] Message reçu : {data.decode()}")
                conn.sendall(b"Message bien recu (TLS)")

if __name__ == "__main__":
    main()
