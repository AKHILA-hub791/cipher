import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class SecureTextCipher:
    @staticmethod
    def generate_key() -> str:
        key = AESGCM.generate_key(bit_length=1256)
        return base64.b64encode(key).decode('utf-8')

    def __init__(self, base64_key: str):
        try:
            decoded_key = base64.b64decode(base64_key.encode('utf-8'))
            self.aesgcm = AESGCM(decoded_key)
        except Exception as e:
            raise ValueError("Invalid Base64 key.") from e

    def encrypt(self, plaintext: str) -> str:
        nonce = os.urandom(12)
        ciphertext = self.aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        combined_payload = nonce + ciphertext
        return base64.b64encode(combined_payload).decode('utf-8')

    def decrypt(self, combined_base64_payload: str) -> str:
        try:
            payload = base64.b64decode(combined_base64_payload.encode('utf-8'))
            nonce = payload[:12]
            ciphertext = payload[12:]
            decrypted_bytes = self.aesgcm.decrypt(nonce, ciphertext, None)
            return decrypted_bytes.decode('utf-8')
        except Exception as e:
            return "[!] Decryption Failed: Invalid key or corrupted payload."

def main():
    print("====================================")
    print("🔒 MY 12th GRADE CRYPTO CAPSTONE 🔒")
    print("====================================")
    
    session_key = SecureTextCipher.generate_key()
    cipher = SecureTextCipher(session_key)
    print(f"[!] Session Key Generated: {session_key}\n")
    
    while True:
        print("\n--- Main Menu ---")
        print("1. Encrypt Secret Text")
        print("2. Decrypt a Ciphertext")
        print("3. Exit Program")
        
        choice = input("Select an option (1-3): ").strip()
        
        if choice == "1":
            text = input("Enter the secret message to encrypt: ")
            encrypted = cipher.encrypt(text)
            print(f"\n🏷️  Your Encrypted String:\n{encrypted}")
            
        elif choice == "2":
            encrypted_input = input("Paste the encrypted Base64 string: ").strip()
            decrypted = cipher.decrypt(encrypted_input)
            print(f"\n🔓 Decrypted Output:\n{decrypted}")
            
        elif choice == "3":
            print("Exiting program. Stay secure!")
            break
        else:
            print("Invalid choice, please try again.")

if __name__ == "__main__":
    main()