import sys
import zlib

MOD = 65521


def adler32(data: bytes) -> int:
    a, b = 1, 0
    for byte in data:
        a = (a + byte) % MOD
        b = (b + a) % MOD
    return (b << 16) | a


def report(data: bytes) -> None:
    a, b = 1, 0
    width = 60

    print("=" * width)
    print(f"  ADLER-32  |  вход: {len(data)} байт")
    print("=" * width)
    print(f"  {'#':>3}  {'байт':>4}  {'симв':>4}  {'a':>7}  {'b':>10}")
    print("-" * width)

    for i, byte in enumerate(data, 1):
        a = (a + byte) % MOD
        b = (b + a) % MOD
        ch = chr(byte) if 32 <= byte < 127 else "."
        print(f"  {i:>3}  {byte:>4}  {ch:>4}  {a:>7}  {b:>10}")

    checksum = (b << 16) | a
    print("-" * width)
    print(f"  a (low 16)  = {a:>10}   0x{a:04x}")
    print(f"  b (high 16) = {b:>10}   0x{b:04x}")
    print("=" * width)
    print(f"  CHECKSUM    = {checksum:>10}   0x{checksum:08x}")
    print(f"  zlib.adler32= {zlib.adler32(data):>10}   совпадение: "
          f"{checksum == zlib.adler32(data)}")
    print("=" * width)


if __name__ == "__main__":
    raw = sys.argv[1] if len(sys.argv) > 1 else "Wikipedia"
    report(raw.encode("utf-8"))
