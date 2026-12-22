from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import socket
import threading
import hashlib

# Initialize server socket
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind(('localhost', 12345))
server_socket.listen(5)

# Generate RSA key pair
server_key = RSA.generate(2048)

# List of connected clients: (client_socket, aes_key, client_name)
clients = []
clients_lock = threading.Lock()

# Function to encrypt message
def encrypt_message(key, message):
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(message.encode('utf-8'), AES.block_size))
    return cipher.iv + ciphertext

# Function to decrypt message
def decrypt_message(key, encrypted_message):
    iv = encrypted_message[:AES.block_size]
    ciphertext = encrypted_message[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_message = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_message.decode('utf-8')

# Helper to broadcast a message to all other clients
def broadcast(sender_socket, message):
    with clients_lock:
        targets = list(clients)
    for client, key, _ in targets:
        if client != sender_socket:
            try:
                encrypted = encrypt_message(key, message)
                client.send(encrypted)
            except OSError:
                pass

# Function to handle client connection
def handle_client(client_socket, client_address):
    print(f"Connected with {client_address}")
    client_name = str(client_address)
    client_entry = None

    try:
        # Send server's public key to client
        client_socket.send(server_key.publickey().export_key(format='PEM'))

        # Receive client's public key
        client_received_key = RSA.import_key(client_socket.recv(2048))

        # Generate AES key for message encryption
        aes_key = get_random_bytes(16)

        # Encrypt the AES key using the client's public key
        cipher_rsa = PKCS1_OAEP.new(client_received_key)
        encrypted_aes_key = cipher_rsa.encrypt(aes_key)
        client_socket.send(encrypted_aes_key)

        # Receive client's name (encrypted with AES)
        encrypted_name = client_socket.recv(1024)
        if not encrypted_name:
            return
        client_name = decrypt_message(aes_key, encrypted_name).strip() or str(client_address)
        print(f"Client {client_address} identified as: {client_name}")

        # Add client to the list
        client_entry = (client_socket, aes_key, client_name)
        with clients_lock:
            clients.append(client_entry)

        broadcast(client_socket, f"[System] {client_name} joined the chat.")

        while True:
            encrypted_message = client_socket.recv(1024)
            if not encrypted_message:
                break
            decrypted_message = decrypt_message(aes_key, encrypted_message)
            print(f"Received from {client_name} {client_address}: {decrypted_message}")

            if decrypted_message == "exit":
                broadcast(client_socket, f"[System] {client_name} left the chat.")
                break

            # Send received message with sender's name to all other clients
            broadcast(client_socket, f"[{client_name}]: {decrypted_message}")
    except (ConnectionResetError, ConnectionAbortedError, OSError):
        pass
    finally:
        if client_entry is not None:
            with clients_lock:
                if client_entry in clients:
                    clients.remove(client_entry)
        client_socket.close()
        print(f"Connection with {client_name} {client_address} closed")

# Accept and handle client connections
print("Server is listening on localhost:12345...")
while True:
    client_socket, client_address = server_socket.accept()
    client_thread = threading.Thread(target=handle_client, args=(client_socket, client_address), daemon=True)
    client_thread.start()
