from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import binascii
import os 

#Use the current working directory if file is not available 
BASE = os.getcwd()

#Ensure the output directory exists
output_dir = os.path.join(BASE, 'output')
os.makedirs(output_dir, exist_ok=True)
decrypted_file = os.path.join(output_dir, 'decrypted_task2.txt') 

#Hex-encoded AES key and ciphertext
key_hex = '140b41b22a29beb4061bda66b6747e14'
ciphertext_hex = '4ca00ff4c898d61e1edbf1800618fb2828a226d160dad07883d04e008a7897ee2e4b7465d5290d0c0e6c6822236e1daafb94ffe0c5da05d9476be028ad7c1d81'

#Decoding the hex values to bytes
key = binascii.unhexlify(key_hex)
ciphertext = binascii.unhexlify(ciphertext_hex)

#Extracting the IV and the actual encrypted message
iv = ciphertext[:16]
encrypted_message = ciphertext[16:]

#Creating a new AES cipher object in CBC mode
cipher = AES.new(key, AES.MODE_CBC, iv)

#Decrypting the message and removing the padding
decrypted_message = unpad(cipher.decrypt(encrypted_message), AES.block_size)

#Printing the decrypted plaintext
print("Decrypted Plaintext:", decrypted_message.decode('utf-8'))

#Writing the decrypted message to the output file
with open(decrypted_file, 'w') as f:
    f.write(decrypted_message.decode('utf-8'))


# Royal Melbourne Institution of Technology(2024) Practical code archive: Week 4. Security in Computing and Information Technology, Week 4. Available at: [https://rmit.instructure.com/courses/131922/files/40600205?wrap=1] (Accessed: 10 October 2024)