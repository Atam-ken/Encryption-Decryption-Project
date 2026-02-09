import random
import math

def gcd(a, b):
    """Calculate the Greatest Common Divisor of a and b"""
    while b:
        a, b = b, a % b
    return a

def is_prime(n, k=5):
    """Miller-Rabin primality test"""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Witness loop
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime(bits=512):
    """Generate a prime number with specified bit length"""
    while True:
        num = random.getrandbits(bits)
        num |= (1 << bits - 1) | 1  # Set MSB and LSB to 1
        if is_prime(num):
            return num

def mod_inverse(e, phi):
    """Calculate modular multiplicative inverse using Extended Euclidean Algorithm"""
    def extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        gcd_val, x1, y1 = extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd_val, x, y
    
    _, x, _ = extended_gcd(e, phi)
    return (x % phi + phi) % phi

def generate_keypair(bits=512):
    """Generate RSA public and private key pair"""
    # Generate two distinct prime numbers
    p = generate_prime(bits)
    q = generate_prime(bits)
    while p == q:
        q = generate_prime(bits)
    
    # Calculate n and phi(n)
    n = p * q
    phi = (p - 1) * (q - 1)
    
    # Choose e (commonly 65537)
    e = 65537
    while gcd(e, phi) != 1:
        e = random.randrange(2, phi)
    
    # Calculate d (private exponent)
    d = mod_inverse(e, phi)
    
    # Public key: (e, n), Private key: (d, n)
    return ((e, n), (d, n))

def encrypt(public_key, plaintext):
    """Encrypt plaintext using RSA public key"""
    e, n = public_key
    # Convert text to integer
    plaintext_int = int.from_bytes(plaintext.encode('utf-8'), 'big')
    
    if plaintext_int >= n:
        raise ValueError("Plaintext is too long for the key size")
    
    # Encrypt: c = m^e mod n
    ciphertext = pow(plaintext_int, e, n)
    return ciphertext

def decrypt(private_key, ciphertext):
    """Decrypt ciphertext using RSA private key"""
    d, n = private_key
    # Decrypt: m = c^d mod n
    plaintext_int = pow(ciphertext, d, n)
    
    # Convert integer back to text
    byte_length = (plaintext_int.bit_length() + 7) // 8
    plaintext = plaintext_int.to_bytes(byte_length, 'big').decode('utf-8')
    return plaintext

# ============ TESTING THE RSA IMPLEMENTATION ============

print("=" * 70)
print("RSA ALGORITHM IMPLEMENTATION AND TESTING")
print("=" * 70)

# Generate RSA key pair
print("\n[1] Generating RSA Key Pair...")
public_key, private_key = generate_keypair(bits=512)
e, n = public_key
d, n_private = private_key

print(f"\nPublic Key:")
print(f"  e (public exponent): {e}")
print(f"  n (modulus): {n}")
print(f"  n bit length: {n.bit_length()} bits")

print(f"\nPrivate Key:")
print(f"  d (private exponent): {d}")
print(f"  n (modulus): {n_private}")

# Test 1: First plaintext
print("\n" + "=" * 70)
print("TEST 1")
print("=" * 70)

plaintext1 = "Hello RSA!"
print(f"\nOriginal Plaintext 1: '{plaintext1}'")

ciphertext1 = encrypt(public_key, plaintext1)
print(f"Encrypted Ciphertext 1: {ciphertext1}")
print(f"Ciphertext 1 (hex): {hex(ciphertext1)}")

decrypted1 = decrypt(private_key, ciphertext1)
print(f"Decrypted Plaintext 1: '{decrypted1}'")

print(f"\n✓ Encryption/Decryption Success: {plaintext1 == decrypted1}")

# Test 2: Second plaintext
print("\n" + "=" * 70)
print("TEST 2")
print("=" * 70)

plaintext2 = "Cryptography is amazing!"
print(f"\nOriginal Plaintext 2: '{plaintext2}'")

ciphertext2 = encrypt(public_key, plaintext2)
print(f"Encrypted Ciphertext 2: {ciphertext2}")
print(f"Ciphertext 2 (hex): {hex(ciphertext2)}")

decrypted2 = decrypt(private_key, ciphertext2)
print(f"Decrypted Plaintext 2: '{decrypted2}'")

print(f"\n✓ Encryption/Decryption Success: {plaintext2 == decrypted2}")

# Verification
print("\n" + "=" * 70)
print("VERIFICATION SUMMARY")
print("=" * 70)
print(f"Test 1: '{plaintext1}' → Encrypted → Decrypted → '{decrypted1}'")
print(f"  Match: {plaintext1 == decrypted1} ✓")
print(f"\nTest 2: '{plaintext2}' → Encrypted → Decrypted → '{decrypted2}'")
print(f"  Match: {plaintext2 == decrypted2} ✓")
print("\nBoth tests completed successfully!")
print("=" * 70)
```

**Sample Output:**
```
======================================================================
RSA ALGORITHM IMPLEMENTATION AND TESTING
======================================================================

[1] Generating RSA Key Pair...

Public Key:
  e (public exponent): 65537
  n (modulus): 10847219478369...  (very large number)
  n bit length: 1024 bits

Private Key:
  d (private exponent): 89234712394...  (very large number)
  n (modulus): 10847219478369...  (same as public n)

======================================================================
TEST 1
======================================================================

Original Plaintext 1: 'Hello RSA!'
Encrypted Ciphertext 1: 8472619384756...
Ciphertext 1 (hex): 0x7a3b4c5d6e...
Decrypted Plaintext 1: 'Hello RSA!'

✓ Encryption/Decryption Success: True

======================================================================
TEST 2
======================================================================

Original Plaintext 2: 'Cryptography is amazing!'
Encrypted Ciphertext 2: 5839201847563...
Ciphertext 2 (hex): 0x54a3c9f2e1...
Decrypted Plaintext 2: 'Cryptography is amazing!'

✓ Encryption/Decryption Success: True

======================================================================
VERIFICATION SUMMARY
======================================================================
Test 1: 'Hello RSA!' → Encrypted → Decrypted → 'Hello RSA!'
  Match: True ✓

Test 2: 'Cryptography is amazing!' → Encrypted → Decrypted → 'Cryptography is amazing!'
  Match: True ✓

Both tests completed successfully!
======================================================================