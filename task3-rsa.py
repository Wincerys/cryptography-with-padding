import os
import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

# Fix for making paths work on all OS
BASE = os.path.dirname(os.path.abspath(__file__))

# Create keys of x-bit size
# Note the time scaling from 1024 to 2048-bit key is about 3 times longer
def generate_keys():
    os.makedirs(os.path.join(BASE, "keys"), exist_ok=True)
    public_keys = os.path.join(BASE, "keys", "public_key_task3.pem")
    private_keys = os.path.join(BASE, "keys", "private_key_task3.pem")

    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()

    with open(public_keys, 'wb') as f:
        f.write(public_key)
    
    with open(private_keys, 'wb') as f:
        f.write(private_key)
    
    return private_key, public_key

# Encrypt plaintext
def encrypt_file(file_path, public_key, output_path):
    with open(file_path, "rb") as file:
        plaintext = file.read()

    public_key = RSA.import_key(public_key)
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    ciphertext = cipher.encrypt(plaintext)

    with open(output_path, "wb") as file:
        file.write(ciphertext)

# Decrypt ciphertext
def decrypt_file(encrypted_file_path, private_key, output_path):
    with open(encrypted_file_path, "rb") as file:
        ciphertext = file.read()

    private_key = RSA.import_key(private_key)
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    plaintext = cipher.decrypt(ciphertext)

    with open(output_path, "wb") as file:
        file.write(plaintext)

# Sign a message with the private key
def sign_message(private_key, message):
    private_key = RSA.import_key(private_key)
    message_hash = SHA256.new(message)
    signature = pkcs1_15.new(private_key).sign(message_hash)
    return signature

# Verify a message's signature with the public key
def verify_signature(public_key, message, signature):
    public_key = RSA.import_key(public_key)
    message_hash = SHA256.new(message)
    try:
        pkcs1_15.new(public_key).verify(message_hash, signature)
        return True  # Signature is valid
    except (ValueError, TypeError):
        return False  # Signature is invalid

def main():
    # Define file paths using BASE for relative paths
    file_path = os.path.join(BASE, "input", "task3.txt")
    encrypted_file_path = os.path.join(BASE, "output", "encrypted_task3.txt")
    decrypted_file_path = os.path.join(BASE, "output", "decrypted_task3.txt")
    os.makedirs(os.path.join(BASE, "output"), exist_ok=True)

    # Generate RSA 2048-bit keys
    private_key, public_key = generate_keys()

    # Measure total time from encryption to decryption
    start_time = time.time()

    # Encrypt the file
    encrypt_file(file_path, public_key, encrypted_file_path)

    # Decrypt the file
    decrypt_file(encrypted_file_path, private_key, decrypted_file_path)

    total_time = time.time() - start_time
    print(f"Total time taken for 2048-bit RSA encryption and decryption: {total_time:.6f} seconds")

    # Sign a message
    message = b"This is a very important message."
    signature = sign_message(private_key, message)
    print(f"Signature: {signature.hex()}")

    # Verify the signature
    is_valid = verify_signature(public_key, message, signature)
    if is_valid:
        print("Signature is valid.")
    else:
        print("Signature is invalid.")

if __name__ == "__main__":
    main()

#  Royal Melbourne Institution of Technology(2024) Practical code archive: Week 6. Security in Computing and Information Technology, Week 6. Available at: [https://rmit.instructure.com/courses/131922/files/40615367?wrap=1] (Accessed: 3 October 2024)