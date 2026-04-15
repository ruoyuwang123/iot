"""
Standalone Verification Test
=============================
This script verifies the ENTIRE ML-KEM + AES-GCM crypto pipeline in a single
process, WITHOUT needing Mosquitto, Docker, or any network infrastructure.

It simulates:
  1. Cloud: ML-KEM-512 KeyGen → produces (pk, sk)
  2. Gateway: Encap(pk) → produces (ciphertext, shared_secret_gw)
  3. Cloud: Decap(ciphertext, sk) → produces shared_secret_cloud
  4. Verify: shared_secret_gw == shared_secret_cloud
  5. Gateway: AES-GCM Encrypt(shared_secret, sensor_data)
  6. Cloud: AES-GCM Decrypt(shared_secret, encrypted_data)
  7. Verify: decrypted_data == original sensor_data

Run:  python3 test_crypto.py
"""

import json
import os
import time
import base64

try:
    import oqs
except ImportError:
    print("ERROR: liboqs-python not installed.")
    print("Install instructions:")
    print("  1. Build liboqs C library from source (see README.md)")
    print("  2. pip install liboqs-python")
    exit(1)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    print("ERROR: cryptography library not installed.")
    print("  pip install cryptography")
    exit(1)


KEM_ALGORITHM = "ML-KEM-512"

def separator(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def main():
    print("Post-Quantum IoT Security Gateway — Crypto Verification Test")
    print("=" * 60)

    # ------------------------------------------------------------------
    # Phase 1: ML-KEM Key Exchange
    # ------------------------------------------------------------------
    separator("Phase 1: ML-KEM-512 Key Exchange")

    # --- Cloud Side: KeyGen ---
    print(f"\n[Cloud] Initialising {KEM_ALGORITHM} ...")
    kem_cloud = oqs.KeyEncapsulation(KEM_ALGORITHM)

    t0 = time.perf_counter()
    public_key = kem_cloud.generate_keypair()
    t1 = time.perf_counter()
    keygen_ms = (t1 - t0) * 1000

    print(f"[Cloud] KeyGen completed in {keygen_ms:.3f} ms")
    print(f"[Cloud] Public Key size: {len(public_key)} bytes")

    # Simulate MQTT transport: Base64 encode/decode
    pk_b64 = base64.b64encode(public_key).decode("utf-8")
    pk_json = json.dumps({"alg": KEM_ALGORITHM, "public_key_b64": pk_b64})
    print(f"[Cloud] PK JSON payload size: {len(pk_json)} bytes")

    # --- Gateway Side: Encap ---
    received_pk = base64.b64decode(json.loads(pk_json)["public_key_b64"])
    kem_gw = oqs.KeyEncapsulation(KEM_ALGORITHM)

    t0 = time.perf_counter()
    ciphertext, shared_secret_gw = kem_gw.encap_secret(received_pk)
    t1 = time.perf_counter()
    encap_ms = (t1 - t0) * 1000

    print(f"\n[Gateway] Encap completed in {encap_ms:.3f} ms")
    print(f"[Gateway] Ciphertext size: {len(ciphertext)} bytes")
    print(f"[Gateway] Shared Secret: {shared_secret_gw.hex()}")

    # Simulate MQTT transport
    ct_b64 = base64.b64encode(ciphertext).decode("utf-8")
    ct_json = json.dumps({"gateway_id": "gw-edge-01", "ciphertext_b64": ct_b64})
    print(f"[Gateway] CT JSON payload size: {len(ct_json)} bytes")

    # --- Cloud Side: Decap ---
    received_ct = base64.b64decode(json.loads(ct_json)["ciphertext_b64"])

    t0 = time.perf_counter()
    shared_secret_cloud = kem_cloud.decap_secret(received_ct)
    t1 = time.perf_counter()
    decap_ms = (t1 - t0) * 1000

    print(f"\n[Cloud] Decap completed in {decap_ms:.3f} ms")
    print(f"[Cloud] Shared Secret: {shared_secret_cloud.hex()}")

    # --- Verify shared secrets match ---
    if shared_secret_gw == shared_secret_cloud:
        print("\n✅ PASS: Shared secrets match!")
    else:
        print("\n❌ FAIL: Shared secrets DO NOT match!")
        return

    # ------------------------------------------------------------------
    # Phase 2: AES-256-GCM Data Encryption
    # ------------------------------------------------------------------
    separator("Phase 2: AES-256-GCM Data Encryption")

    # Simulate sensor data
    sensor_data = {
        "device_id": "sensor-01",
        "timestamp": "2026-02-28T18:00:00Z",
        "temp": 25.73,
        "humidity": 62.14,
    }
    plaintext = json.dumps(sensor_data).encode("utf-8")
    print(f"\n[IoT Node] Original data: {sensor_data}")
    print(f"[IoT Node] Plaintext size: {len(plaintext)} bytes")

    # --- Gateway Side: AES Encrypt ---
    nonce = os.urandom(12)
    aesgcm = AESGCM(shared_secret_gw)

    t0 = time.perf_counter()
    aes_ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    t1 = time.perf_counter()
    encrypt_ms = (t1 - t0) * 1000

    encrypted_payload = json.dumps({
        "gateway_id": "gw-edge-01",
        "nonce_b64": base64.b64encode(nonce).decode("utf-8"),
        "encrypted_payload_b64": base64.b64encode(aes_ciphertext).decode("utf-8"),
    })

    print(f"\n[Gateway] AES-GCM Encrypt completed in {encrypt_ms:.3f} ms")
    print(f"[Gateway] Nonce: {nonce.hex()} (12 bytes)")
    print(f"[Gateway] AES ciphertext size: {len(aes_ciphertext)} bytes "
          f"(includes 16-byte GCM tag)")
    print(f"[Gateway] Encrypted JSON payload size: {len(encrypted_payload)} bytes")
    print(f"[Gateway] Bandwidth overhead: +{len(encrypted_payload) - len(plaintext)} bytes "
          f"({len(encrypted_payload)/len(plaintext):.2f}x)")

    # --- Cloud Side: AES Decrypt ---
    recv_data = json.loads(encrypted_payload)
    recv_nonce = base64.b64decode(recv_data["nonce_b64"])
    recv_ct = base64.b64decode(recv_data["encrypted_payload_b64"])

    aesgcm_cloud = AESGCM(shared_secret_cloud)

    t0 = time.perf_counter()
    decrypted = aesgcm_cloud.decrypt(recv_nonce, recv_ct, None)
    t1 = time.perf_counter()
    decrypt_ms = (t1 - t0) * 1000

    restored_data = json.loads(decrypted.decode("utf-8"))
    print(f"\n[Cloud] AES-GCM Decrypt completed in {decrypt_ms:.3f} ms")
    print(f"[Cloud] Restored data: {restored_data}")

    # --- Verify data integrity ---
    if restored_data == sensor_data:
        print("\n✅ PASS: Decrypted data matches original sensor data!")
    else:
        print("\n❌ FAIL: Decrypted data does NOT match!")
        return

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    separator("Performance Summary")
    print(f"  ML-KEM-512 KeyGen  : {keygen_ms:.3f} ms")
    print(f"  ML-KEM-512 Encap   : {encap_ms:.3f} ms")
    print(f"  ML-KEM-512 Decap   : {decap_ms:.3f} ms")
    print(f"  AES-256-GCM Encrypt: {encrypt_ms:.3f} ms")
    print(f"  AES-256-GCM Decrypt: {decrypt_ms:.3f} ms")
    print(f"  Public Key Size    : {len(public_key)} bytes")
    print(f"  Ciphertext Size    : {len(ciphertext)} bytes")
    print(f"  Shared Secret Size : {len(shared_secret_gw)} bytes")
    print(f"  Plaintext Payload  : {len(plaintext)} bytes")
    print(f"  Encrypted Payload  : {len(encrypted_payload)} bytes")
    print(f"  Bandwidth Overhead : +{len(encrypted_payload) - len(plaintext)} bytes")
    print(f"\n{'='*60}")
    print(f"  ALL TESTS PASSED ✅")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
