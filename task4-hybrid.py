from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes, padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

#CFB moved to the 'decrepit' module in newer versions of cryptography and is being
#removed from ciphers.modes; import it from wherever this version provides it.
try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    CFB = modes.CFB
from base64 import b64encode
from os import urandom
import os

BASE = os.path.dirname(os.path.abspath(__file__))

#Function to generate RSA public and private keys
def generate_rsa_keys():
    #Defining file paths to save the RSA keys
    os.makedirs(os.path.join(BASE, "keys"), exist_ok=True)
    public_keys = os.path.join(BASE, "keys", "public_key_task4.pem")
    private_keys = os.path.join(BASE, "keys", "private_key_task4.pem")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    #Extracting the public key from the private key
    public_key = private_key.public_key()

    #Serialising the private key to bytes for saving it in PEM format
    private_key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    #Serialising the public key to bytes for saving it in PEM format
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    #Writing the public key to a file
    with open(public_keys, 'wb') as f:
        f.write(public_key_bytes)
    
    #Writing the private key to a file
    with open(private_keys, 'wb') as f:
        f.write(private_key_bytes)

    #Returning the generated RSA keys for later use
    return private_key, public_key

#Function to encrypt a message using a symmetric key and then encrypt the symmetric key with an RSA public key.
#The output file holds everything needed to decrypt it with the private key:
#   RSA-encrypted AES key (key_size / 8 bytes) + IV (16 bytes) + AES ciphertext
def encrypt_message(input_file, encrypted_file, public_key):
    # Generate a 32-byte random symmetric key for AES encryption
    symmetric_key = urandom(32)

    #Reading the plaintext message from the input file
    with open(input_file, 'rb') as f:
        plaintext = f.read()

    #Generating a random 16-byte initialisation vector (IV) for AES encryption in CFB mode
    iv = urandom(16)

    #Setting up AES encryption using the symmetric key and IV in CFB mode
    cipher = Cipher(algorithms.AES(symmetric_key), CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    #Apply PKCS7 padding to the plaintext message to match the AES block size
    padder = sym_padding.PKCS7(algorithms.AES.block_size).padder()
    padded_data = padder.update(plaintext) + padder.finalize()

    #Encrypting the padded message using the AES encryptor
    encrypted_message = encryptor.update(padded_data) + encryptor.finalize()

    #Encrypting the symmetric key using the RSA public key and OAEP padding scheme
    encrypted_key = public_key.encrypt(
        symmetric_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    #Writing the encrypted symmetric key, IV and encrypted message to the output file
    with open(encrypted_file, 'wb') as f:
        f.write(encrypted_key + iv + encrypted_message)

    #Printing the encrypted message and encrypted symmetric key
    print("Encrypted Message (Base64):", b64encode(encrypted_message).decode())
    print("Encrypted Symmetric Key (Base64):", b64encode(encrypted_key).decode())
    
    #Returning the encrypted message, IV and encrypted symmetric key for decryption
    return encrypted_message, iv, encrypted_key

#Function to decrypt a file written by encrypt_message, using the RSA private key
def decrypt_file(encrypted_file, decrypted_file, private_key):
    #Splitting the file into the encrypted symmetric key, the IV and the encrypted message
    with open(encrypted_file, 'rb') as f:
        data = f.read()
    key_length = private_key.key_size // 8
    encrypted_key = data[:key_length]
    iv = data[key_length:key_length + 16]
    encrypted_message = data[key_length + 16:]

    # Decrypt the symmetric key using the RSA private key and OAEP padding scheme
    symmetric_key = private_key.decrypt(
        encrypted_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    #Setting up AES decryption using the decrypted symmetric key and IV in CFB mode
    cipher = Cipher(algorithms.AES(symmetric_key), CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()

    #Decrypt the message and remove padding to retrieve the original plaintext
    padded_message = decryptor.update(encrypted_message) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(algorithms.AES.block_size).unpadder()
    decrypted_message = unpadder.update(padded_message) + unpadder.finalize()

    #Writing the decrypted message to an output file (as bytes, so line endings are kept exactly)
    with open(decrypted_file, 'wb') as f:
        f.write(decrypted_message)

    #Printing the decrypted message
    print("Decrypted Message:", decrypted_message.decode())
    
    #Returning the decrypted message as a string
    return decrypted_message.decode()

def main():
    #Defining file paths for input, encrypted, and decrypted files
    input_file = os.path.join(BASE, 'input', 'task1.txt')
    encrypted_file = os.path.join(BASE, 'output', 'encrypted_task4.txt')
    decrypted_file = os.path.join(BASE, 'output', 'decrypted_task4.txt')
    os.makedirs(os.path.join(BASE, 'output'), exist_ok=True)

    #Generating RSA keys
    private_key, public_key = generate_rsa_keys()

    #Encrypting the message using the public key
    encrypt_message(input_file, encrypted_file, public_key)

    #Decrypting the message using the private key, from the encrypted file alone
    decrypt_file(encrypted_file, decrypted_file, private_key)


if __name__ == "__main__":
    main()


# Royal Melbourne Institution of Technology(2024) Practical code archive: Week 7. Security in Computing and Information Technology, Week 7. Available at: [https://rmit.instructure.com/courses/131922/files/40882733?wrap=1] (Accessed: 12 October 2024)