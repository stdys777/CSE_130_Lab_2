import os       
import struct   
import time     
import random   

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

KEY = os.urandom(16)      
BLOCK_SIZE = 16            
IMAGE_PATH = "test_image.bmp"
OUTPUT_DIR = "."


def encrypt_one_block(key, block):
    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()
    return encryptor.update(block) + encryptor.finalize()


def xor_two_bytearrays(a, b):
    result = b""
    for x, y in zip(a, b):
        result += bytes([x ^ y])
    return result


def add_padding(data):
    how_many_to_add = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    padding = bytes([how_many_to_add] * how_many_to_add)
    return data + padding


def remove_padding(data):
    how_many_to_remove = data[-1]
    return data[:-how_many_to_remove]


def read_bmp_file(path):
    with open(path, "rb") as f:
        raw_bytes = f.read()

    pixel_start = struct.unpack_from("<I", raw_bytes, 10)[0]

    header = raw_bytes[:pixel_start]
    pixels = raw_bytes[pixel_start:]
    return header, pixels


def save_bmp_file(header, pixel_data, path):
    with open(path, "wb") as f:
        f.write(header + pixel_data)


# ECB - Electronic Codebook
def ecb_encrypt(plaintext, key):
    padded = add_padding(plaintext)
    ciphertext = b""

    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i : i + BLOCK_SIZE]
        encrypted_block = encrypt_one_block(key, block)
        ciphertext += encrypted_block

    return ciphertext, None  


def ecb_decrypt(ciphertext, key, iv=None):
    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return remove_padding(padded_plaintext)



# CBC - Cipher Block Chaining
def cbc_encrypt(plaintext, key):
    iv = os.urandom(BLOCK_SIZE)  
    padded = add_padding(plaintext)
    ciphertext = b""

    previous_block = iv 

    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i : i + BLOCK_SIZE]

        mixed = xor_two_bytearrays(block, previous_block)
        encrypted_block = encrypt_one_block(key, mixed)

        ciphertext += encrypted_block
        previous_block = encrypted_block  

    return ciphertext, iv


def cbc_decrypt(ciphertext, key, iv):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return remove_padding(padded_plaintext)



# OFB - Output Feedback
def ofb_encrypt(plaintext, key):
    iv = os.urandom(BLOCK_SIZE)

    keystream = b""
    current_block = iv
    while len(keystream) < len(plaintext):
        current_block = encrypt_one_block(key, current_block)
        keystream += current_block

    ciphertext = xor_two_bytearrays(plaintext, keystream[:len(plaintext)])
    return ciphertext, iv


def ofb_decrypt(ciphertext, key, iv):
    keystream = b""
    current_block = iv
    while len(keystream) < len(ciphertext):
        current_block = encrypt_one_block(key, current_block)
        keystream += current_block

    plaintext = xor_two_bytearrays(ciphertext, keystream[:len(ciphertext)])
    return plaintext


# CTR - Counter Mode
def ctr_encrypt(plaintext, key):
    nonce = os.urandom(8) 
    ciphertext = b""

    block_number = 0
    for i in range(0, len(plaintext), BLOCK_SIZE):
        counter_block = nonce + struct.pack(">Q", block_number)

        keystream_chunk = encrypt_one_block(key, counter_block)

        chunk = plaintext[i : i + BLOCK_SIZE]
        ciphertext += xor_two_bytearrays(chunk, keystream_chunk[:len(chunk)])

        block_number += 1

    return ciphertext, nonce


def ctr_decrypt(ciphertext, key, nonce):
    plaintext = b""

    block_number = 0
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        counter_block = nonce + struct.pack(">Q", block_number)
        keystream_chunk = encrypt_one_block(key, counter_block)

        chunk = ciphertext[i : i + BLOCK_SIZE]
        plaintext += xor_two_bytearrays(chunk, keystream_chunk[:len(chunk)])

        block_number += 1

    return plaintext



def task2_encrypt_images():
    header, pixels = read_bmp_file(IMAGE_PATH)
    original_pixel_length = len(pixels)

    saved_ivs = {}

    mode_names   = ["ecb",        "cbc",        "ofb",        "ctr"]
    encrypt_fns  = [ecb_encrypt,  cbc_encrypt,  ofb_encrypt,  ctr_encrypt]
    decrypt_fns  = [ecb_decrypt,  cbc_decrypt,  ofb_decrypt,  ctr_decrypt]

    for mode_name, enc_fn, dec_fn in zip(mode_names, encrypt_fns, decrypt_fns):

        ciphertext, iv = enc_fn(pixels, KEY)
        saved_ivs[mode_name] = iv

        display_ciphertext = (ciphertext + bytes(original_pixel_length))[:original_pixel_length]

        encrypted_path = os.path.join(OUTPUT_DIR, mode_name + "_encrypted.bmp")
        save_bmp_file(header, display_ciphertext, encrypted_path)

        decrypted_pixels = dec_fn(ciphertext, KEY, iv)

        decrypted_path = os.path.join(OUTPUT_DIR, mode_name + "_decrypted.bmp")
        save_bmp_file(header, decrypted_pixels[:original_pixel_length], decrypted_path)

    return saved_ivs, header, pixels, original_pixel_length


def task3_corruption_test(saved_ivs, header, pixels, original_pixel_length):
    print("TASK 3")
    NUMBER_OF_BIT_FLIPS = 8

    mode_names   = ["ecb",        "cbc",        "ofb",        "ctr"]
    encrypt_fns  = [ecb_encrypt,  cbc_encrypt,  ofb_encrypt,  ctr_encrypt]
    decrypt_fns  = [ecb_decrypt,  cbc_decrypt,  ofb_decrypt,  ctr_decrypt]

    for mode_name, enc_fn, dec_fn in zip(mode_names, encrypt_fns, decrypt_fns):

        ciphertext, iv = enc_fn(pixels, KEY)

        corrupted = bytearray(ciphertext)

        total_bits = len(corrupted) * 8
        bits_to_flip = random.sample(range(total_bits), NUMBER_OF_BIT_FLIPS)

        for bit_position in bits_to_flip:
            byte_index = bit_position // 8   
            bit_index  = bit_position % 8   
            corrupted[byte_index] ^= (1 << bit_index) 

        try:
            decrypted_corrupted = dec_fn(bytes(corrupted), KEY, iv)
        except Exception as error:
            print(f"  [{mode_name.upper()}]  Decryption error: {error}")
            decrypted_corrupted = pixels

        wrong_bytes = 0
        for original_byte, recovered_byte in zip(pixels, decrypted_corrupted[:original_pixel_length]):
            if original_byte != recovered_byte:
                wrong_bytes += 1

        output_path = os.path.join(OUTPUT_DIR, mode_name + "_corrupted_dec.bmp")
        save_bmp_file(header, decrypted_corrupted[:original_pixel_length], output_path)

        print(f"[{mode_name.upper()}]  {NUMBER_OF_BIT_FLIPS} bits flipped -> "
              f" wrong bytes: {wrong_bytes}")


def task4_benchmark():
    print()
    print("TASK 4")

    REPEATS = 5      
    SIZES   = [64, 128, 256, 512]

    _, full_pixels = read_bmp_file(IMAGE_PATH)

    mode_names   = ["ecb",        "cbc",        "ofb",        "ctr"]
    encrypt_fns  = [ecb_encrypt,  cbc_encrypt,  ofb_encrypt,  ctr_encrypt]
    decrypt_fns  = [ecb_decrypt,  cbc_decrypt,  ofb_decrypt,  ctr_decrypt]

    print(f"\n  {'Size':>8} | {'Mode':>5} | {'Enc (ms)':>10} | {'Dec (ms)':>10}")
    print("  " + "-" * 44)

    for size in SIZES:
        num_pixels = size * size
        pixel_data = (full_pixels * (num_pixels // len(full_pixels) + 1))[:num_pixels]

        for mode_name, enc_fn, dec_fn in zip(mode_names, encrypt_fns, decrypt_fns):

            enc_times = []
            dec_times = []

            for _ in range(REPEATS):
                start = time.perf_counter()
                ciphertext, iv = enc_fn(pixel_data, KEY)
                end = time.perf_counter()
                enc_times.append(end - start)

                start = time.perf_counter()
                dec_fn(ciphertext, KEY, iv)
                end = time.perf_counter()
                dec_times.append(end - start)

            avg_enc_ms = round(sum(enc_times) / REPEATS * 1000, 3)
            avg_dec_ms = round(sum(dec_times) / REPEATS * 1000, 3)

            print(f"  {size:>4}x{size:<3} | {mode_name.upper():>5} | {avg_enc_ms:>10} | {avg_dec_ms:>10}")

        print("  " + "-" * 44)




if __name__ == "__main__":
    saved_ivs, header, pixels, original_pixel_length = task2_encrypt_images()
    task3_corruption_test(saved_ivs, header, pixels, original_pixel_length)
    task4_benchmark()
    
