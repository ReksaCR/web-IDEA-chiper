"""
Implementasi Algoritma IDEA (International Data Encryption Algorithm)
Dibuat dari scratch tanpa library kriptografi.

Spesifikasi:
- Block size: 64-bit
- Key size: 128-bit
- Rounds: 8 putaran + 1 output transformation
- Subkeys: 52 subkey @ 16-bit
- Operasi: XOR, ADD mod 2^16, MUL mod 2^16+1
"""

MASK16 = 0xFFFF
MOD_MUL = 0x10001  # 2^16 + 1 = 65537
MOD_ADD = 0x10000  # 2^16    = 65536


# ─────────────────────────────────────────────
# Operasi Dasar
# ─────────────────────────────────────────────

def mul(a, b):
    """Perkalian modulo 2^16+1, dengan konvensi 0 ≡ 2^16."""
    a &= MASK16
    b &= MASK16
    if not a: a = MOD_MUL - 1
    if not b: b = MOD_MUL - 1
    result = (a * b) % MOD_MUL
    return 0 if result == MOD_MUL - 1 else result


def add(a, b):
    """Penjumlahan modulo 2^16."""
    return (a + b) & MASK16


def xor(a, b):
    """XOR bitwise."""
    return a ^ b


def mul_inv(a):
    """Multiplicative inverse mod 2^16+1 menggunakan Extended Euclidean."""
    a &= MASK16
    if a <= 1:
        return a
    b, c, s, t = MOD_MUL, a, 0, 1
    while c > 1:
        q, r = divmod(b, c)
        b, c = c, r
        s, t = t, s - q * t
    return t % MOD_MUL


def add_inv(a):
    """Additive inverse modulo 2^16."""
    return (-a) & MASK16


# ─────────────────────────────────────────────
# Key Schedule — Generate 52 Subkey 16-bit
# ─────────────────────────────────────────────

def generate_subkeys(key_128bit: int) -> list:
    """
    Menghasilkan 52 subkey 16-bit dari kunci 128-bit.
    Metode: geser sirkuler 25 bit ke kiri, ambil 8 subkey per iterasi.
    """
    subkeys = []
    k = key_128bit & ((1 << 128) - 1)

    while len(subkeys) < 52:
        for i in range(7, -1, -1):
            subkeys.append((k >> (i * 16)) & MASK16)
        k = ((k << 25) | (k >> 103)) & ((1 << 128) - 1)

    return subkeys[:52]


# ─────────────────────────────────────────────
# Proses Enkripsi Satu Blok 64-bit
# ─────────────────────────────────────────────

def encrypt_block(data: int, sk: list) -> int:
    """
    Enkripsi satu blok 64-bit menggunakan 52 subkey (enkripsi subkey).
    8 putaran MA structure + output transformation.
    """
    x1 = (data >> 48) & MASK16
    x2 = (data >> 32) & MASK16
    x3 = (data >> 16) & MASK16
    x4 = data & MASK16

    for r in range(8):
        z = sk[r * 6:]
        # Langkah 1-4: operasi per sub-blok
        a = mul(x1, z[0])
        b = add(x2, z[1])
        c = add(x3, z[2])
        d = mul(x4, z[3])
        # Langkah 5-6: XOR silang
        e = a ^ c
        f = b ^ d
        # Langkah 7-9: MA Box
        g = mul(e, z[4])
        h = add(f, g)
        j = mul(h, z[5])
        l = add(g, j)
        # Output putaran + swap X2/X3 (kecuali putaran terakhir)
        if r < 7:
            x1, x2, x3, x4 = a ^ j, c ^ j, b ^ l, d ^ l
        else:
            x1, x2, x3, x4 = a ^ j, b ^ l, c ^ j, d ^ l

    # Output transformation (half-round ke-9)
    z = sk[48:]
    y1 = mul(x1, z[0])
    y2 = add(x2, z[1])
    y3 = add(x3, z[2])
    y4 = mul(x4, z[3])

    return (y1 << 48) | (y2 << 32) | (y3 << 16) | y4


# ─────────────────────────────────────────────
# Proses Dekripsi Satu Blok 64-bit
# ─────────────────────────────────────────────

def decrypt_block(data: int, ek: list) -> int:
    """
    Dekripsi satu blok 64-bit menggunakan enkripsi subkey (diinverse secara langsung).
    Proses dekripsi adalah inverse eksplisit dari enkripsi.
    """
    # Inverse output transformation
    z = ek[48:]
    x1 = mul(( data >> 48) & MASK16, mul_inv(z[0]))
    x2 = (((data >> 32) & MASK16) - z[1]) & MASK16
    x3 = (((data >> 16) & MASK16) - z[2]) & MASK16
    x4 = mul(data & MASK16, mul_inv(z[3]))

    # 8 putaran (terbalik: putaran 7 → 0)
    for r in range(7, -1, -1):
        z = ek[r * 6:]

        # Undo swap X2/X3 yang terjadi di putaran 0–6
        if r < 7:
            x2, x3 = x3, x2

        # Dari properti MA: x1^x3 = e, x2^x4 = f
        e = x1 ^ x3
        f = x2 ^ x4
        g = mul(e, z[4])
        h = add(f, g)
        j = mul(h, z[5])
        l = add(g, j)

        # Kembalikan a, b, c, d
        a = x1 ^ j
        b = x2 ^ l
        c = x3 ^ j
        d = x4 ^ l

        # Inverse operasi 1-4
        x1 = mul(a, mul_inv(z[0]))
        x2 = (b - z[1]) & MASK16
        x3 = (c - z[2]) & MASK16
        x4 = mul(d, mul_inv(z[3]))

    return (x1 << 48) | (x2 << 32) | (x3 << 16) | x4


# ─────────────────────────────────────────────
# PKCS#7-style Padding untuk blok 64-bit
# ─────────────────────────────────────────────

def pad(data: bytes) -> bytes:
    """Tambah padding agar panjang data kelipatan 8 byte (64-bit)."""
    pad_len = 8 - (len(data) % 8)
    return data + bytes([pad_len] * pad_len)


def unpad(data: bytes) -> bytes:
    """Hapus padding."""
    if not data:
        raise ValueError("Data kosong")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8:
        raise ValueError("Padding tidak valid")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Padding tidak valid atau kunci salah")
    return data[:-pad_len]


# ─────────────────────────────────────────────
# API Publik: encrypt / decrypt
# ─────────────────────────────────────────────

def encrypt(plaintext: str, key_hex: str) -> dict:
    """
    Enkripsi plaintext string dengan kunci 128-bit (hex 32 karakter).
    Mengembalikan dict: ciphertext_hex, ciphertext_base64, blocks, subkeys_preview.
    """
    import base64

    key_int = int(key_hex, 16)
    subkeys = generate_subkeys(key_int)

    plaintext_bytes = plaintext.encode('utf-8')
    padded = pad(plaintext_bytes)

    ciphertext_bytes = b''
    blocks_detail = []

    for i in range(0, len(padded), 8):
        block = padded[i:i + 8]
        block_int = int.from_bytes(block, 'big')
        cipher_int = encrypt_block(block_int, subkeys)
        cipher_bytes = cipher_int.to_bytes(8, 'big')
        ciphertext_bytes += cipher_bytes

        blocks_detail.append({
            'block_num': i // 8 + 1,
            'plaintext_hex': block.hex(),
            'ciphertext_hex': cipher_bytes.hex(),
        })

    return {
        'ciphertext_hex': ciphertext_bytes.hex(),
        'ciphertext_base64': base64.b64encode(ciphertext_bytes).decode(),
        'blocks': blocks_detail,
        'subkeys_preview': [hex(k) for k in subkeys[:6]],
    }


def decrypt(ciphertext_hex: str, key_hex: str) -> dict:
    """
    Dekripsi ciphertext hex dengan kunci 128-bit (hex 32 karakter).
    Mengembalikan dict: plaintext.
    """
    key_int = int(key_hex, 16)
    subkeys = generate_subkeys(key_int)

    ciphertext_bytes = bytes.fromhex(ciphertext_hex)

    plaintext_bytes = b''
    for i in range(0, len(ciphertext_bytes), 8):
        block = ciphertext_bytes[i:i + 8]
        block_int = int.from_bytes(block, 'big')
        plain_int = decrypt_block(block_int, subkeys)
        plaintext_bytes += plain_int.to_bytes(8, 'big')

    plaintext_bytes = unpad(plaintext_bytes)
    return {'plaintext': plaintext_bytes.decode('utf-8')}
