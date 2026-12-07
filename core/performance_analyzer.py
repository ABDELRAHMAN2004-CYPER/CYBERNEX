"""DES vs AES performance analyzer.
Measures encryption/decryption time, size, throughput on sample data.
DES is included for educational comparison only (obsolete/insecure).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, asdict
from typing import List, Dict, Tuple

from core.encryption_engine import (
    encrypt_bytes_aes, decrypt_bytes_aes,
    encrypt_bytes_des, decrypt_bytes_des,
)


@dataclass
class BenchResult:
    algorithm: str
    size_label: str
    size_bytes: int
    encrypt_ms: float
    decrypt_ms: float
    encrypted_size: int
    throughput_enc_mbps: float
    throughput_dec_mbps: float

    def to_dict(self) -> dict:
        return asdict(self)


SIZES = [
    ("10 KB", 10 * 1024),
    ("100 KB", 100 * 1024),
    ("1 MB", 1 * 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
]


def _mbps(size_bytes: int, seconds: float) -> float:
    if seconds <= 0:
        return 0.0
    return round((size_bytes / (1024 * 1024)) / seconds, 3)


def _bench_one(algorithm: str, data: bytes, password: str, rounds: int = 1) -> Tuple[float, float, int]:
    if algorithm == "AES":
        enc = encrypt_bytes_aes
        dec = decrypt_bytes_aes
    else:
        enc = encrypt_bytes_des
        dec = decrypt_bytes_des
    # warmup not needed; measure average of rounds
    enc_total = 0.0
    dec_total = 0.0
    out = b""
    plain_back = b""
    for _ in range(rounds):
        t0 = time.perf_counter()
        out = enc(data, password)
        t1 = time.perf_counter()
        plain_back = dec(out, password)
        t2 = time.perf_counter()
        enc_total += (t1 - t0)
        dec_total += (t2 - t1)
    if plain_back != data:
        raise ValueError(f"{algorithm} round-trip integrity check failed.")
    return (enc_total / rounds, dec_total / rounds, len(out))


def run_benchmark(sizes: List[Tuple[str, int]] = None, password: str = "cybernex-demo") -> List[BenchResult]:
    sizes = sizes or SIZES
    results: List[BenchResult] = []
    # deterministic-ish sample content but not secret; include varied bytes
    base = (b"CYBERNEX benchmark sample data 0123456789 ABCDEF " * 1024)
    for label, size in sizes:
        data = (base * ((size // len(base)) + 1))[:size]
        for algo in ("AES", "DES"):
            # fewer rounds for big sizes to keep UI responsive
            rounds = 1 if size >= 1024 * 1024 else 3
            enc_s, dec_s, enc_size = _bench_one(algo, data, password, rounds=rounds)
            results.append(BenchResult(
                algorithm=algo,
                size_label=label,
                size_bytes=size,
                encrypt_ms=round(enc_s * 1000, 3),
                decrypt_ms=round(dec_s * 1000, 3),
                encrypted_size=enc_size,
                throughput_enc_mbps=_mbps(size, enc_s),
                throughput_dec_mbps=_mbps(size, dec_s),
            ))
    return results


def comparison_summary() -> dict:
    return {
        "des": {
            "name": "DES (Data Encryption Standard)",
            "key_bits": 56,
            "block_size": 64,
            "status": "Obsolete / insecure for real-world protection",
            "notes": "Small key space makes brute force feasible. Included for educational comparison only.",
        },
        "aes": {
            "name": "AES (Advanced Encryption Standard)",
            "key_bits": "128 / 192 / 256 (this app uses 256-bit)",
            "block_size": 128,
            "status": "Modern standard, widely trusted when used correctly",
            "notes": "Large key space and strong design. AES-256-GCM also provides integrity (auth tag).",
        },
        "fairness_note": (
            "Both algorithms are measured on the same data and same machine using Python/PyCryptodome. "
            "AES-GCM includes authentication (tag) overhead; DES-CBC uses PKCS#7 padding. "
            "Results show implementation performance, not just raw cipher cost."
        ),
    }


def results_to_rows(results: List[BenchResult]) -> List[dict]:
    return [r.to_dict() for r in results]

