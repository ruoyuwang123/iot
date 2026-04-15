"""
Cloud Server — Post-Quantum IoT Data Receiver
==============================================
This module simulates the cloud-side IoT platform. It performs two roles:

Phase 1 — ML-KEM Key Exchange:
    1. Generate an ML-KEM-512 keypair (PK, SK).
    2. Publish the public key (Base64) to topic `pqc/pk`.
    3. Subscribe to `pqc/ct`, receive the gateway's ciphertext, and
       call `decap_secret()` to derive the shared symmetric key.

Phase 2 — AES-GCM Decryption:
    4. Subscribe to `cloud/data`.
    5. Decrypt the incoming AES-256-GCM ciphertext using the shared key.
    6. Print the restored plaintext sensor data.

Evaluation hooks are included for performance benchmarking.
"""

import json
import time
import base64
import os
import sys

import oqs
import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BROKER_HOST = os.environ.get("MQTT_BROKER_HOST", "localhost")
BROKER_PORT = 1883
KEM_ALGORITHM = "ML-KEM-512"

# Topic definitions
TOPIC_PK = "pqc/pk"         # Cloud → Gateway  (public key)
TOPIC_CT = "pqc/ct"         # Gateway → Cloud  (ciphertext)
TOPIC_CLOUD_DATA = "cloud/data"  # Gateway → Cloud  (encrypted sensor data)

# ---------------------------------------------------------------------------
# Global State
# ---------------------------------------------------------------------------
shared_secret = None   # 32-byte symmetric key derived from ML-KEM
kem = None             # oqs.KeyEncapsulation instance (holds secret key)

# Evaluation metrics
metrics = {
    "keygen_ms": 0.0,
    "decap_ms": 0.0,
    "aes_decrypt_count": 0,
    "aes_decrypt_total_ms": 0.0,
    "pk_size_bytes": 0,
    "ct_size_bytes": 0,
}


# ---------------------------------------------------------------------------
# MQTT Callbacks
# ---------------------------------------------------------------------------
def on_connect(client, userdata, flags, reason_code, properties):
    """Subscribe to gateway-related topics once connected."""
    if reason_code == 0:
        print(f"[Cloud] Connected to MQTT Broker at {BROKER_HOST}:{BROKER_PORT}")
        client.subscribe(TOPIC_CT)
        client.subscribe(TOPIC_CLOUD_DATA)
        print(f"[Cloud] Subscribed to '{TOPIC_CT}' and '{TOPIC_CLOUD_DATA}'")

        # --- Phase 1: Generate ML-KEM keypair and publish PK ---
        publish_public_key(client)
    else:
        print(f"[Cloud] Connection failed with code {reason_code}")
        sys.exit(1)


def on_message(client, userdata, msg):
    """Route incoming messages to the appropriate handler."""
    if msg.topic == TOPIC_CT:
        handle_ciphertext(msg.payload)
    elif msg.topic == TOPIC_CLOUD_DATA:
        handle_encrypted_data(msg.payload)


# ---------------------------------------------------------------------------
# Phase 1: ML-KEM Key Exchange
# ---------------------------------------------------------------------------
def publish_public_key(client):
    """Generate ML-KEM-512 keypair and publish the public key via MQTT."""
    global kem, metrics

    print(f"\n{'='*60}")
    print(f"[Cloud] Phase 1: ML-KEM Key Exchange")
    print(f"{'='*60}")
    print(f"[Cloud] Initialising {KEM_ALGORITHM} ...")

    kem = oqs.KeyEncapsulation(KEM_ALGORITHM)

    # Benchmark KeyGen
    t0 = time.perf_counter()
    public_key = kem.generate_keypair()
    t1 = time.perf_counter()
    metrics["keygen_ms"] = (t1 - t0) * 1000

    pk_b64 = base64.b64encode(public_key).decode("utf-8")
    metrics["pk_size_bytes"] = len(public_key)

    payload = json.dumps({
        "alg": KEM_ALGORITHM,
        "public_key_b64": pk_b64,
    })
    client.publish(TOPIC_PK, payload, retain=True)

    print(f"[Cloud] KeyGen completed in {metrics['keygen_ms']:.3f} ms")
    print(f"[Cloud] Public key size: {metrics['pk_size_bytes']} bytes")
    print(f"[Cloud] Public key published to '{TOPIC_PK}'")
    print(f"[Cloud] Waiting for gateway ciphertext on '{TOPIC_CT}' ...\n")


def handle_ciphertext(raw_payload):
    """Receive gateway's ciphertext, perform decapsulation to derive shared secret."""
    global shared_secret, metrics

    data = json.loads(raw_payload)
    ct_b64 = data["ciphertext_b64"]
    gateway_id = data.get("gateway_id", "unknown")
    ciphertext = base64.b64decode(ct_b64)
    metrics["ct_size_bytes"] = len(ciphertext)

    # Benchmark Decap
    t0 = time.perf_counter()
    shared_secret = kem.decap_secret(ciphertext)
    t1 = time.perf_counter()
    metrics["decap_ms"] = (t1 - t0) * 1000

    print(f"[Cloud] Received ciphertext from gateway '{gateway_id}'")
    print(f"[Cloud] Ciphertext size: {metrics['ct_size_bytes']} bytes")
    print(f"[Cloud] Decap completed in {metrics['decap_ms']:.3f} ms")
    print(f"[Cloud] Shared Secret (hex): {shared_secret.hex()}")
    print(f"\n{'='*60}")
    print(f"[Cloud] Phase 2: Secure Data Channel Established")
    print(f"{'='*60}")
    print(f"[Cloud] Listening for encrypted sensor data on '{TOPIC_CLOUD_DATA}' ...\n")


# ---------------------------------------------------------------------------
# Phase 2: AES-GCM Decryption
# ---------------------------------------------------------------------------
def handle_encrypted_data(raw_payload):
    """Decrypt AES-256-GCM encrypted sensor data from the gateway."""
    global metrics

    if shared_secret is None:
        print("[Cloud] WARNING: Received encrypted data but no shared secret yet. Discarding.")
        return

    data = json.loads(raw_payload)
    nonce = base64.b64decode(data["nonce_b64"])
    ciphertext = base64.b64decode(data["encrypted_payload_b64"])
    gateway_id = data.get("gateway_id", "unknown")

    # Record encrypted payload size for bandwidth analysis
    encrypted_size = len(raw_payload)

    # Benchmark AES decrypt
    t0 = time.perf_counter()
    aesgcm = AESGCM(shared_secret)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    t1 = time.perf_counter()
    decrypt_ms = (t1 - t0) * 1000

    metrics["aes_decrypt_count"] += 1
    metrics["aes_decrypt_total_ms"] += decrypt_ms

    sensor_data = json.loads(plaintext.decode("utf-8"))

    print(f"[Cloud] Decrypted from '{gateway_id}' ({decrypt_ms:.3f} ms) | "
          f"Encrypted payload: {encrypted_size} bytes | "
          f"Data: {sensor_data}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    client = mqtt.Client(callback_api_version=CallbackAPIVersion.VERSION2, client_id="cloud-server")
    client.on_connect = on_connect
    client.on_message = on_message

    print(f"[Cloud] Starting Cloud Server ...")
    print(f"[Cloud] KEM Algorithm: {KEM_ALGORITHM}")
    print(f"[Cloud] Connecting to broker at {BROKER_HOST}:{BROKER_PORT} ...")

    client.connect(BROKER_HOST, BROKER_PORT, keepalive=60)

    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print(f"\n[Cloud] Shutting down.")
        print(f"\n{'='*60}")
        print(f"[Cloud] === Performance Summary ===")
        print(f"  ML-KEM KeyGen      : {metrics['keygen_ms']:.3f} ms")
        print(f"  ML-KEM Decap       : {metrics['decap_ms']:.3f} ms")
        print(f"  Public Key Size    : {metrics['pk_size_bytes']} bytes")
        print(f"  Ciphertext Size    : {metrics['ct_size_bytes']} bytes")
        if metrics["aes_decrypt_count"] > 0:
            avg = metrics["aes_decrypt_total_ms"] / metrics["aes_decrypt_count"]
            print(f"  AES Decrypt (avg)  : {avg:.3f} ms  ({metrics['aes_decrypt_count']} messages)")
        print(f"{'='*60}")
    finally:
        client.disconnect()


if __name__ == "__main__":
    main()
