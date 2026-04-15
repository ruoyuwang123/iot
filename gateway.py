"""
PQC Security Gateway — Edge Proxy
==================================
This module implements the edge security gateway that sits between the
trusted local IoT network and the untrusted public cloud.

Phase 1 — ML-KEM Key Exchange:
    1. Subscribe to `pqc/pk` to receive the cloud's ML-KEM-512 public key.
    2. Call `encap_secret(pk)` to produce a ciphertext and shared secret.
    3. Publish the ciphertext (Base64) back to `pqc/ct`.

Phase 2 — AES-GCM Encryption Proxy:
    4. Subscribe to `local/data` for plaintext sensor readings.
    5. State machine guard: discard data if PQC handshake is incomplete.
    6. Encrypt the plaintext with AES-256-GCM using the shared secret.
    7. Publish the encrypted payload to `cloud/data`.

Evaluation hooks are included for performance benchmarking.
"""

import json
import os
import time
import base64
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
GATEWAY_ID = "gw-edge-01"

# Topic definitions
TOPIC_PK = "pqc/pk"             # Cloud → Gateway  (public key)
TOPIC_CT = "pqc/ct"             # Gateway → Cloud  (ciphertext)
TOPIC_LOCAL_DATA = "local/data"  # IoT → Gateway    (plaintext sensor data)
TOPIC_CLOUD_DATA = "cloud/data"  # Gateway → Cloud  (encrypted sensor data)

# ---------------------------------------------------------------------------
# Global State
# ---------------------------------------------------------------------------
shared_secret = None  # 32-byte symmetric key derived from ML-KEM

# Evaluation metrics
metrics = {
    "encap_ms": 0.0,
    "aes_encrypt_count": 0,
    "aes_encrypt_total_ms": 0.0,
}


# ---------------------------------------------------------------------------
# MQTT Callbacks
# ---------------------------------------------------------------------------
def on_connect(client, userdata, flags, reason_code, properties):
    """Subscribe to the PQC public key topic and local sensor data."""
    if reason_code == 0:
        print(f"[Gateway] Connected to MQTT Broker at {BROKER_HOST}:{BROKER_PORT}")
        client.subscribe(TOPIC_PK)
        client.subscribe(TOPIC_LOCAL_DATA)
        print(f"[Gateway] Subscribed to '{TOPIC_PK}' and '{TOPIC_LOCAL_DATA}'")
        print(f"[Gateway] Waiting for cloud public key on '{TOPIC_PK}' ...\n")
    else:
        print(f"[Gateway] Connection failed with code {reason_code}")
        sys.exit(1)


def on_message(client, userdata, msg):
    """Route incoming messages to the appropriate handler."""
    if msg.topic == TOPIC_PK:
        handle_public_key(client, msg.payload)
    elif msg.topic == TOPIC_LOCAL_DATA:
        handle_local_data(client, msg.payload)


# ---------------------------------------------------------------------------
# Phase 1: ML-KEM Key Exchange
# ---------------------------------------------------------------------------
def handle_public_key(client, raw_payload):
    """Receive cloud's public key, perform encapsulation, return ciphertext."""
    global shared_secret, metrics

    data = json.loads(raw_payload)
    alg = data.get("alg", KEM_ALGORITHM)
    pk_b64 = data["public_key_b64"]
    public_key = base64.b64decode(pk_b64)

    print(f"{'='*60}")
    print(f"[Gateway] Phase 1: ML-KEM Key Exchange")
    print(f"{'='*60}")
    print(f"[Gateway] Received public key ({len(public_key)} bytes) for {alg}")

    kem = oqs.KeyEncapsulation(alg)

    # Benchmark Encap
    t0 = time.perf_counter()
    ciphertext, shared_secret = kem.encap_secret(public_key)
    t1 = time.perf_counter()
    metrics["encap_ms"] = (t1 - t0) * 1000

    # Publish ciphertext back to cloud
    ct_b64 = base64.b64encode(ciphertext).decode("utf-8")
    payload = json.dumps({
        "gateway_id": GATEWAY_ID,
        "ciphertext_b64": ct_b64,
    })
    client.publish(TOPIC_CT, payload)

    print(f"[Gateway] Encap completed in {metrics['encap_ms']:.3f} ms")
    print(f"[Gateway] Ciphertext size: {len(ciphertext)} bytes")
    print(f"[Gateway] Shared Secret (hex): {shared_secret.hex()}")
    print(f"[Gateway] Ciphertext published to '{TOPIC_CT}'")
    print(f"\n{'='*60}")
    print(f"[Gateway] Phase 2: Secure Proxy Active")
    print(f"{'='*60}")
    print(f"[Gateway] Now proxying local/data → cloud/data with AES-256-GCM\n")


# ---------------------------------------------------------------------------
# Phase 2: AES-GCM Encryption Proxy
# ---------------------------------------------------------------------------
def handle_local_data(client, raw_payload):
    """Intercept plaintext sensor data, encrypt with AES-GCM, forward to cloud."""
    global metrics

    # State machine guard: do not forward data until PQC handshake is complete
    if shared_secret is None:
        print("[Gateway] Handshake incomplete — discarding sensor data.")
        return

    plaintext = raw_payload  # already bytes from MQTT

    # Record original plaintext size for bandwidth comparison
    plaintext_size = len(plaintext)

    # Generate a fresh 12-byte nonce for each message
    nonce = os.urandom(12)

    # Benchmark AES encrypt
    t0 = time.perf_counter()
    aesgcm = AESGCM(shared_secret)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    t1 = time.perf_counter()
    encrypt_ms = (t1 - t0) * 1000

    metrics["aes_encrypt_count"] += 1
    metrics["aes_encrypt_total_ms"] += encrypt_ms

    # Build encrypted payload
    encrypted_payload = json.dumps({
        "gateway_id": GATEWAY_ID,
        "nonce_b64": base64.b64encode(nonce).decode("utf-8"),
        "encrypted_payload_b64": base64.b64encode(ciphertext).decode("utf-8"),
    })
    client.publish(TOPIC_CLOUD_DATA, encrypted_payload)

    print(f"[Gateway] Encrypted & forwarded | "
          f"Plaintext: {plaintext_size} B → Encrypted: {len(encrypted_payload)} B | "
          f"AES encrypt: {encrypt_ms:.3f} ms")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    client = mqtt.Client(callback_api_version=CallbackAPIVersion.VERSION2, client_id="pqc-gateway")
    client.on_connect = on_connect
    client.on_message = on_message

    print(f"[Gateway] Starting PQC Security Gateway '{GATEWAY_ID}' ...")
    print(f"[Gateway] KEM Algorithm: {KEM_ALGORITHM}")
    print(f"[Gateway] Connecting to broker at {BROKER_HOST}:{BROKER_PORT} ...")

    client.connect(BROKER_HOST, BROKER_PORT, keepalive=60)

    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print(f"\n[Gateway] Shutting down.")
        print(f"\n{'='*60}")
        print(f"[Gateway] === Performance Summary ===")
        print(f"  ML-KEM Encap       : {metrics['encap_ms']:.3f} ms")
        if metrics["aes_encrypt_count"] > 0:
            avg = metrics["aes_encrypt_total_ms"] / metrics["aes_encrypt_count"]
            print(f"  AES Encrypt (avg)  : {avg:.3f} ms  ({metrics['aes_encrypt_count']} messages)")
        print(f"{'='*60}")
    finally:
        client.disconnect()


if __name__ == "__main__":
    main()
