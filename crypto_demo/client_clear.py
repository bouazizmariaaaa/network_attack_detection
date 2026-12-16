import socket

SERVER_IP = "192.168.56.104"  # IP UBUNTU SERVER
PORT = 9999

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((SERVER_IP, PORT))
        message = "mot_de_passe_secret=admin123"
        s.sendall(message.encode())
        print(f"[Client clair] Message envoyé : {message}")
        response = s.recv(1024)
        print(f"[Client clair] Réponse du serveur : {response.decode()}")

if __name__ == "__main__":
    main()
