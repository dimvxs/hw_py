from __future__ import annotations
import hashlib
import hmac
import struct
import math
from typing import Union


def to_bytes(data: Union[str, bytes], encoding: str = "utf-8") -> bytes:
    """если строка — кодируем в bytes, иначе возвращаем как есть."""
    return data.encode(encoding) if isinstance(data, str) else data


def pbkdf2_hmac_sha1(password: Union[str, bytes],
                     salt: Union[str, bytes],
                     iterations: int,
                     dklen: int) -> bytes:
    """
    PBKDF2 с PRF = HMAC-SHA1 (реализация RFC 2898 §5.2).

    :param password: пароль (str или bytes)
    :param salt: соль (str или bytes)
    :param iterations: количество итераций (целое >= 1)
    :param dklen: желаемая длина выводного ключа в байтах
    :return: derived key (bytes) длиной dklen
    """
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    password_b = to_bytes(password)
    salt_b = to_bytes(salt)

    hlen = hashlib.sha1().digest_size  # 20
    # Проверка по RFC: maximal (2^32 - 1) * hLen
    if dklen > (2**32 - 1) * hlen:
        raise ValueError("dklen too large")

    l = math.ceil(dklen / hlen)  # количество блоков T_i
    r = dklen - (l - 1) * hlen   # длина последнего блока 

    derived = bytearray()
    for i in range(1, l + 1):
        # INT(i) — 4 байта big-endian
        int_i = struct.pack(">I", i)
        # U_1 = PRF(P, S || INT(i))
        u = hmac.new(password_b, salt_b + int_i, hashlib.sha1).digest()
        t = bytearray(u)  # T_i = U_1 ^ U_2 ^ ... ^ U_c
        # последующие U_j
        for _ in range(1, iterations):
            u = hmac.new(password_b, u, hashlib.sha1).digest()
            # XOR побайтно
            for j in range(hlen):
                t[j] ^= u[j]
        derived.extend(t)
    return bytes(derived[:dklen])


def _run_tests():
    """Запускаем тесты — классические векторы из RFC и сравнение с hashlib."""
    tests = [
        {"password": b"password", "salt": b"salt", "iterations": 1, "dklen": 20},
        {"password": b"password", "salt": b"salt", "iterations": 2, "dklen": 20},
        {"password": b"password", "salt": b"salt", "iterations": 4096, "dklen": 20},
        {"password": b"passwordPASSWORDpassword",
         "salt": b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
         "iterations": 4096, "dklen": 25},
        {"password": b"pass\0word", "salt": b"sa\0lt", "iterations": 4096, "dklen": 16},
    ]

    print("PBKDF2-HMAC-SHA1 tests (custom vs hashlib.pbkdf2_hmac)\n")
    for idx, t in enumerate(tests, start=1):
        pw = t["password"]
        s = t["salt"]
        c = t["iterations"]
        dklen = t["dklen"]
        custom = pbkdf2_hmac_sha1(pw, s, c, dklen)
        builtin = hashlib.pbkdf2_hmac('sha1', pw, s, c, dklen)
        ok = custom == builtin
        print(f"Test {idx}: iterations={c}, dklen={dklen}")
        print(f"  password (repr): {repr(pw)}")
        print(f"  salt (repr):     {repr(s)}")
        print(f"  custom:  {custom.hex()}")
        print(f"  builtin: {builtin.hex()}")
        print(f"  match:   {ok}\n")
    print("Тесты завершены.")


if __name__ == "__main__":
    _run_tests()

    # получаем ключ длиной 32 байта от пароля и соли (строки)
    pw_example = "my secret password"
    salt_example = "unique salt"
    dk = pbkdf2_hmac_sha1(pw_example, salt_example, iterations=10000, dklen=32)
    print("Пример derived key (32 bytes):", dk.hex())
