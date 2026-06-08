import sys
import struct

MASK = 0xFFFFFFFF
DELTA = 0x9E3779B9


def encrypt_block(v0: int, v1: int, key, rounds: int = 32):
    s = 0
    for _ in range(rounds):
        v0 = (v0 + (((v1 << 4 ^ v1 >> 5) + v1) ^ (s + key[s & 3]))) & MASK
        s = (s + DELTA) & MASK
        v1 = (v1 + (((v0 << 4 ^ v0 >> 5) + v0) ^ (s + key[(s >> 11) & 3]))) & MASK
    return v0, v1


def decrypt_block(v0: int, v1: int, key, rounds: int = 32):
    s = (DELTA * rounds) & MASK
    for _ in range(rounds):
        v1 = (v1 - (((v0 << 4 ^ v0 >> 5) + v0) ^ (s + key[(s >> 11) & 3]))) & MASK
        s = (s - DELTA) & MASK
        v0 = (v0 - (((v1 << 4 ^ v1 >> 5) + v1) ^ (s + key[s & 3]))) & MASK
    return v0, v1


def _key_words(key: bytes):
    if len(key) != 16:
        raise ValueError("ключ должен быть ровно 16 байт")
    return list(struct.unpack(">4I", key))


def _pad(data: bytes) -> bytes:
    n = 8 - (len(data) % 8)
    return data + bytes([n]) * n


def _unpad(data: bytes) -> bytes:
    return data[:-data[-1]]


def encrypt(data: bytes, key: bytes, rounds: int = 32) -> bytes:
    k = _key_words(key)
    data = _pad(data)
    out = bytearray()
    for i in range(0, len(data), 8):
        v0, v1 = struct.unpack(">2I", data[i:i + 8])
        v0, v1 = encrypt_block(v0, v1, k, rounds)
        out += struct.pack(">2I", v0, v1)
    return bytes(out)


def decrypt(data: bytes, key: bytes, rounds: int = 32) -> bytes:
    k = _key_words(key)
    out = bytearray()
    for i in range(0, len(data), 8):
        v0, v1 = struct.unpack(">2I", data[i:i + 8])
        v0, v1 = decrypt_block(v0, v1, k, rounds)
        out += struct.pack(">2I", v0, v1)
    return _unpad(bytes(out))


def report(text: str, key: bytes, rounds: int = 32) -> None:
    width = 60
    data = text.encode("utf-8")
    ct = encrypt(data, key, rounds)
    pt = decrypt(ct, key, rounds)

    print("=" * width)
    print(f"  XTEA  |  rounds: {rounds}  |  key: 128 bit  |  block: 64 bit")
    print("=" * width)
    print(f"  ключ        : {key.hex()}")
    print(f"  открытый    : {text!r}  ({len(data)} байт)")
    print(f"  с дополнен. : {len(_pad(data))} байт ({len(_pad(data)) // 8} блок.)")
    print("-" * width)

    k = _key_words(key)
    padded = _pad(data)
    for i in range(0, len(padded), 8):
        blk = i // 8 + 1
        v0, v1 = struct.unpack(">2I", padded[i:i + 8])
        e0, e1 = encrypt_block(v0, v1, k, rounds)
        print(f"  блок {blk:>2}  in : {v0:08x} {v1:08x}")
        print(f"          out: {e0:08x} {e1:08x}")

    print("-" * width)
    print(f"  ШИФР (hex)  : {ct.hex()}")
    print(f"  РАСШИФР.    : {pt.decode('utf-8', 'replace')!r}")
    print(f"  совпадение  : {pt == data}")
    print("=" * width)


if __name__ == "__main__":
    text = sys.argv[1] if len(sys.argv) > 1 else "Hello, XTEA!"
    key = bytes.fromhex(sys.argv[2]) if len(sys.argv) > 2 \
        else bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    report(text, key)
