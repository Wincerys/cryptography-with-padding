from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import binascii
import os 

#Paths are relative to this script, so it works from any working directory
BASE = os.path.dirname(os.path.abspath(__file__))

#Read the hex-encoded AES key and ciphertext from input/task2.txt, which has the form:
#   CBC key: <hex>
#   CBC Ciphertext:
#   <hex>
def read_key_and_ciphertext(input_file_path):
    with open(input_file_path, 'r') as f:
        lines = [line.strip() for line in f if line.strip()]

    key_hex = None
    ciphertext_hex = None
    for i, line in enumerate(lines):
        if line.lower().startswith('cbc key:'):
            key_hex = line.split(':', 1)[1].strip()
        elif line.lower().startswith('cbc ciphertext:'):
            ciphertext_hex = line.split(':', 1)[1].strip() or lines[i + 1]

    if key_hex is None or ciphertext_hex is None:
        raise ValueError(f"{input_file_path} must contain 'CBC key:' and 'CBC Ciphertext:' entries")
    return key_hex, ciphertext_hex

#Decrypt a hex-encoded AES-CBC ciphertext whose first 16 bytes are the IV
def decrypt(key_hex, ciphertext_hex):
    #Decoding the hex values to bytes
    key = binascii.unhexlify(key_hex)
    ciphertext = binascii.unhexlify(ciphertext_hex)

    #Extracting the IV and the actual encrypted message
    iv = ciphertext[:16]
    encrypted_message = ciphertext[16:]

    #Creating a new AES cipher object in CBC mode
    cipher = AES.new(key, AES.MODE_CBC, iv)

    #Decrypting the message and removing the padding
    return unpad(cipher.decrypt(encrypted_message), AES.block_size)

def main():
    input_file = os.path.join(BASE, 'input', 'task2.txt')
    output_dir = os.path.join(BASE, 'output')
    os.makedirs(output_dir, exist_ok=True)
    decrypted_file = os.path.join(output_dir, 'decrypted_task2.txt')

    key_hex, ciphertext_hex = read_key_and_ciphertext(input_file)
    decrypted_message = decrypt(key_hex, ciphertext_hex)

    #Printing the decrypted plaintext
    print("Decrypted Plaintext:", decrypted_message.decode('utf-8'))

    #Writing the decrypted message to the output file
    with open(decrypted_file, 'wb') as f:
        f.write(decrypted_message)


if __name__ == "__main__":
    main()


# Royal Melbourne Institution of Technology(2024) Practical code archive: Week 4. Security in Computing and Information Technology, Week 4. Available at: [https://rmit.instructure.com/courses/131922/files/40600205?wrap=1] (Accessed: 10 October 2024)