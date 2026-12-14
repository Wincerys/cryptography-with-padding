from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, padding
import os
import os.path

BASE = os.path.dirname(os.path.abspath(__file__))

# Function to encrypt the task1.txt file and produce encrypted output.
def encrypt_file(input_file_path, output_file_path, password):
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = kdf.derive(password.encode())
    print("Derived Key (Hex):", key.hex())

    # Generate a random IV for AES CBC mode
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    # Open the task1.txt file to read in bytes
    with open(input_file_path, 'rb') as f:
        plaintext = f.read()

    # Apply PKCS7 padding to ensure the plaintext is a multiple of the block size
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded_plaintext = padder.update(plaintext) + padder.finalize()

    # Encrypt the padded data
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    print("Encrypted Data (Hex):", ciphertext.hex())

    # Save the salt, IV, and encrypted data in the output file
    with open(output_file_path, 'wb') as f:
        f.write(salt + iv + ciphertext)

# Function to decrypt the encrypted file and store the decrypted output
def decrypt_file(input_file_path, output_file_path, password):
    with open(input_file_path, 'rb') as f:
        salt = f.read(16)
        iv = f.read(16)
        ciphertext = f.read()

    # Recreate the KDF to derive the key from the password and salt
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = kdf.derive(password.encode())

    # Decrypt the ciphertext
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove the padding to get the original plaintext
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    print("Decrypted Data (Text):", plaintext.decode('utf-8'))

    # Save the decrypted plaintext in the output file
    with open(output_file_path, 'wb') as f:
        f.write(plaintext)

def main():
    # Paths for input and output files
    input_file = os.path.join(BASE, 'input', 'task1.txt')
    encrypted_file = os.path.join(BASE, 'output', 'encrypted_task1.txt')
    decrypted_file = os.path.join(BASE, 'output', 'decrypted_task1.txt')
    os.makedirs(os.path.join(BASE, 'output'), exist_ok=True)

    # Encrypt the task1.txt file
    encrypt_file(input_file, encrypted_file, 'p@33w0rd')

    # Decrypt the previously encrypted file
    decrypt_file(encrypted_file, decrypted_file, 'p@33w0rd')


if __name__ == "__main__":
    main()


# Royal Melbourne Institution of Technology(2024) Lectorial 5. Security in Computing and Information Technology, Week 5. Available at: [https://rmit.instructure.com/courses/131922/files/40600206?wrap=1] (Accessed: 30 September 2024)

# Royal Melbourne Institution of Technology (2024) Lectorial and practical material for Weeks 4 and 5. Security in Computing and Information Technology. Available at: [https://rmit.instructure.com/courses/131922/pages/week-5-learning-and-teaching-material?module_item_id=6598625] [https://rmit.instructure.com/courses/131922/pages/week-4-learning-and-teaching-material?module_item_id=6570423] (Accessed: 30 September 2024).