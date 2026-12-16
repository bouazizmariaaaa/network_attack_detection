from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os

#AES 128
SHARED_KEY = b"cleSecrete16octt"  


def encrypt(message: str) -> bytes:
    cipher = AES.new(SHARED_KEY, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(message.encode(), AES.block_size))
    return cipher.iv + ciphertext


def decrypt(data: bytes) -> str:
    iv = data[:16]
    ciphertext = data[16:]
    cipher = AES.new(SHARED_KEY, AES.MODE_CBC, iv=iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return plaintext.decode()
