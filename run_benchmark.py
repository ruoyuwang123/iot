"""
PQC IoT Security Gateway — Evaluation Benchmark
==================================================
Runs multi-iteration benchmarks for all cryptographic operations and
collects data for the three evaluation dimensions of the system:

  1. Computational Overhead  — KeyGen, Encap, Decap, AES Encrypt, AES Decrypt
  2. Bandwidth Overhead      — Plaintext vs encrypted payload sizes
  3. Security Validation     — Shared secret consistency check

Outputs results to `results/benchmark_data.json` for the plotting script.

Usage:  python3 run_benchmark.py [--iterations N]
"""

import json
import os
import time
import base64
import argparse
import statistics

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
KEM_ALGORITHM = "ML-KEM-512"
DEFAULT_ITERATIONS = 100

# Different payload sizes to test bandwidth overhead scaling
PAYLOAD_SIZES = [
    ("Small (50B)",   50),
    ("Typical (100B)", 100),
    ("Medium (500B)", 500),
    ("Large (1KB)",   1024),
    ("XL (5KB)",      5120),
]


def generate_sensor_payload(size_bytes: int) -> bytes:
    """Generate a realistic JSON sensor payload of approximately the given size."""
    base = {
        "device_id": "sensor-01",
        "timestamp": "2026-03-01T12:00:00Z",
        "temp": 25.73,
        "humidity": 62.14,
    }
    payload = json.dumps(base)
    # Pad with extra fields to reach desired size
    while len(payload.encode()) < size_bytes:
        payload = json.dumps({**base, "padding": "x" * (size_bytes - len(payload.encode()))})
    return payload.encode("utf-8")[:size_bytes]


def benchmark_kem(iterations: int) -> dict:
    """Benchmark ML-KEM-512 KeyGen, Encap, and Decap operations."""
    keygen_times = []
    encap_times = []
    decap_times = []
    ss_match_count = 0

    pk_size = 0
    ct_size = 0
    ss_size = 0

    for i in range(iterations):
        # KeyGen (Cloud side)
        kem_cloud = oqs.KeyEncapsulation(KEM_ALGORITHM)
        t0 = time.perf_counter()
        public_key = kem_cloud.generate_keypair()
        t1 = time.perf_counter()
        keygen_times.append((t1 - t0) * 1000)

        pk_size = len(public_key)

        # Encap (Gateway side)
        kem_gw = oqs.KeyEncapsulation(KEM_ALGORITHM)
        t0 = time.perf_counter()
        ciphertext, ss_gw = kem_gw.encap_secret(public_key)
        t1 = time.perf_counter()
        encap_times.append((t1 - t0) * 1000)

        ct_size = len(ciphertext)
        ss_size = len(ss_gw)

        # Decap (Cloud side)
        t0 = time.perf_counter()
        ss_cloud = kem_cloud.decap_secret(ciphertext)
        t1 = time.perf_counter()
        decap_times.append((t1 - t0) * 1000)

        if ss_gw == ss_cloud:
            ss_match_count += 1

    return {
        "algorithm": KEM_ALGORITHM,
        "iterations": iterations,
        "keygen_ms": keygen_times,
        "encap_ms": encap_times,
        "decap_ms": decap_times,
        "shared_secret_match_rate": ss_match_count / iterations,
        "public_key_bytes": pk_size,
        "ciphertext_bytes": ct_size,
        "shared_secret_bytes": ss_size,
    }


def benchmark_aes(iterations: int, shared_secret: bytes) -> dict:
    """Benchmark AES-256-GCM encrypt and decrypt for various payload sizes."""
    results = []

    for label, size in PAYLOAD_SIZES:
        plaintext = generate_sensor_payload(size)
        encrypt_times = []
        decrypt_times = []

        encrypted_sizes = []
        json_payload_sizes = []

        for _ in range(iterations):
            nonce = os.urandom(12)
            aesgcm = AESGCM(shared_secret)

            # Encrypt
            t0 = time.perf_counter()
            ct = aesgcm.encrypt(nonce, plaintext, None)
            t1 = time.perf_counter()
            encrypt_times.append((t1 - t0) * 1000)

            # Build JSON payload (as transmitted over MQTT)
            json_payload = json.dumps({
                "gateway_id": "gw-edge-01",
                "nonce_b64": base64.b64encode(nonce).decode(),
                "encrypted_payload_b64": base64.b64encode(ct).decode(),
            })
            encrypted_sizes.append(len(ct))
            json_payload_sizes.append(len(json_payload.encode()))

            # Decrypt
            t0 = time.perf_counter()
            pt = aesgcm.decrypt(nonce, ct, None)
            t1 = time.perf_counter()
            decrypt_times.append((t1 - t0) * 1000)

        results.append({
            "label": label,
            "plaintext_bytes": len(plaintext),
            "aes_ciphertext_bytes": encrypted_sizes[0],
            "json_payload_bytes": json_payload_sizes[0],
            "overhead_bytes": json_payload_sizes[0] - len(plaintext),
            "overhead_ratio": json_payload_sizes[0] / len(plaintext),
            "encrypt_ms": encrypt_times,
            "decrypt_ms": decrypt_times,
        })

    return results


def print_stats(label: str, values: list):
    """Print statistical summary for a list of timing values."""
    print(f"  {label:24s}: mean={statistics.mean(values):8.3f} ms | "
          f"std={statistics.stdev(values) if len(values) > 1 else 0:7.3f} ms | "
          f"min={min(values):8.3f} ms | max={max(values):8.3f} ms")


def main():
    parser = argparse.ArgumentParser(description="PQC IoT Gateway Benchmark")
    parser.add_argument("--iterations", "-n", type=int, default=DEFAULT_ITERATIONS,
                        help=f"Number of iterations (default: {DEFAULT_ITERATIONS})")
    args = parser.parse_args()
    n = args.iterations

    print("=" * 70)
    print(f"  PQC IoT Security Gateway — Evaluation Benchmark")
    print(f"  Algorithm: {KEM_ALGORITHM}  |  Iterations: {n}")
    print("=" * 70)

    # --- 1. ML-KEM Benchmark ---
    print(f"\n[1/3] Benchmarking ML-KEM-512 ({n} iterations) ...")
    kem_results = benchmark_kem(n)

    print_stats("KeyGen", kem_results["keygen_ms"])
    print_stats("Encap", kem_results["encap_ms"])
    print_stats("Decap", kem_results["decap_ms"])
    print(f"  Shared Secret Match Rate : {kem_results['shared_secret_match_rate'] * 100:.1f}%")
    print(f"  Public Key Size          : {kem_results['public_key_bytes']} bytes")
    print(f"  Ciphertext Size          : {kem_results['ciphertext_bytes']} bytes")

    # --- 2. AES-GCM Benchmark ---
    print(f"\n[2/3] Benchmarking AES-256-GCM ({n} iterations per payload size) ...")

    # Use a real shared secret from the last KEM run
    kem = oqs.KeyEncapsulation(KEM_ALGORITHM)
    pk = kem.generate_keypair()
    kem_gw = oqs.KeyEncapsulation(KEM_ALGORITHM)
    _, ss = kem_gw.encap_secret(pk)

    aes_results = benchmark_aes(n, ss)
    for r in aes_results:
        print(f"\n  --- {r['label']} ---")
        print_stats("AES Encrypt", r["encrypt_ms"])
        print_stats("AES Decrypt", r["decrypt_ms"])
        print(f"  Plaintext: {r['plaintext_bytes']} B → "
              f"JSON Payload: {r['json_payload_bytes']} B "
              f"(+{r['overhead_bytes']} B, {r['overhead_ratio']:.2f}x)")

    # --- 3. Bandwidth Analysis ---
    print(f"\n[3/3] Bandwidth Overhead Summary")
    print(f"  {'Payload':<18s} {'Plaintext':>10s} {'Encrypted':>10s} {'Overhead':>10s} {'Ratio':>8s}")
    print(f"  {'-'*56}")

    # Include PQC handshake overhead
    pqc_handshake_bytes = kem_results["public_key_bytes"] + kem_results["ciphertext_bytes"]
    print(f"  {'PQC Handshake':<18s} {'N/A':>10s} {pqc_handshake_bytes:>10d} B {pqc_handshake_bytes:>10d} B {'one-time':>8s}")

    for r in aes_results:
        print(f"  {r['label']:<18s} {r['plaintext_bytes']:>10d} B {r['json_payload_bytes']:>10d} B "
              f"{r['overhead_bytes']:>+10d} B {r['overhead_ratio']:>7.2f}x")

    # --- Save results ---
    os.makedirs("results", exist_ok=True)
    output = {
        "config": {
            "algorithm": KEM_ALGORITHM,
            "iterations": n,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "kem": {
            "keygen_ms": kem_results["keygen_ms"],
            "encap_ms": kem_results["encap_ms"],
            "decap_ms": kem_results["decap_ms"],
            "keygen_mean": statistics.mean(kem_results["keygen_ms"]),
            "encap_mean": statistics.mean(kem_results["encap_ms"]),
            "decap_mean": statistics.mean(kem_results["decap_ms"]),
            "keygen_std": statistics.stdev(kem_results["keygen_ms"]) if n > 1 else 0,
            "encap_std": statistics.stdev(kem_results["encap_ms"]) if n > 1 else 0,
            "decap_std": statistics.stdev(kem_results["decap_ms"]) if n > 1 else 0,
            "public_key_bytes": kem_results["public_key_bytes"],
            "ciphertext_bytes": kem_results["ciphertext_bytes"],
            "shared_secret_bytes": kem_results["shared_secret_bytes"],
            "shared_secret_match_rate": kem_results["shared_secret_match_rate"],
        },
        "aes": [],
        "bandwidth": {
            "pqc_handshake_bytes": pqc_handshake_bytes,
        },
    }

    for r in aes_results:
        output["aes"].append({
            "label": r["label"],
            "plaintext_bytes": r["plaintext_bytes"],
            "aes_ciphertext_bytes": r["aes_ciphertext_bytes"],
            "json_payload_bytes": r["json_payload_bytes"],
            "overhead_bytes": r["overhead_bytes"],
            "overhead_ratio": r["overhead_ratio"],
            "encrypt_mean": statistics.mean(r["encrypt_ms"]),
            "decrypt_mean": statistics.mean(r["decrypt_ms"]),
            "encrypt_std": statistics.stdev(r["encrypt_ms"]) if n > 1 else 0,
            "decrypt_std": statistics.stdev(r["decrypt_ms"]) if n > 1 else 0,
            "encrypt_ms": r["encrypt_ms"],
            "decrypt_ms": r["decrypt_ms"],
        })

    outpath = "results/benchmark_data.json"
    with open(outpath, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\n{'='*70}")
    print(f"  Results saved to: {outpath}")
    print(f"  Run 'python3 plot_results.py' to generate charts.")
    print(f"{'='*70}")


if __name__ == "__main__":
    main()
