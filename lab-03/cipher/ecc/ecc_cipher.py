import os
import ecdsa

KEYS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'keys')
if not os.path.exists(KEYS_DIR):
    os.makedirs(KEYS_DIR)


class ECCCipher:
    def __init__(self):
        self.private_key_path = os.path.join(KEYS_DIR, 'privateKey.pem')
        self.public_key_path = os.path.join(KEYS_DIR, 'publicKey.pem')

    def generate_keys(self):
        os.makedirs(KEYS_DIR, exist_ok=True)
        sk = ecdsa.SigningKey.generate()
        vk = sk.get_verifying_key()

        with open(self.private_key_path, 'wb') as p:
            p.write(sk.to_pem())

        with open(self.public_key_path, 'wb') as p:
            p.write(vk.to_pem())

    def load_keys(self):
        with open(self.private_key_path, 'rb') as p:
            sk = ecdsa.SigningKey.from_pem(p.read())

        with open(self.public_key_path, 'rb') as p:
            vk = ecdsa.VerifyingKey.from_pem(p.read())

        return sk, vk

    def sign(self, message, key):
        return key.sign(message.encode('utf-8'))

    def verify(self, message, signature, key):
        try:
            return key.verify(signature, message.encode('utf-8'))
        except ecdsa.BadSignatureError:
            return False
