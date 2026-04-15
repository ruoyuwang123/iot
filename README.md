# Post-Quantum IoT Security Gateway

A Docker-based simulation of a post-quantum secure IoT edge-cloud architecture using **ML-KEM-512** (NIST PQC standard) and **AES-256-GCM**.

## Architecture

```
┌──────────────┐      local/data       ┌──────────────┐      cloud/data      ┌──────────────┐
│   IoT Node   │ ──── (plaintext) ───→ │  PQC Gateway │ ──── (encrypted) ──→ │ Cloud Server │
│ (sensor sim) │                       │  (edge proxy)│                      │ (data center)│
└──────────────┘                       └──────────────┘                      └──────────────┘
                                             ↕  ML-KEM-512 Key Exchange  ↕
                                        pqc/pk (public key)    pqc/ct (ciphertext)
```

## Prerequisites

- **Docker** & **Docker Compose** (for Mosquitto MQTT broker)
- **Python 3.10+**
- **liboqs** C library installed (see below)

## Quick Start

### 1. Install liboqs (C library)

```bash
# Ubuntu / WSL2
sudo apt update && sudo apt install -y cmake gcc ninja-build
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -GNinja .. && ninja && sudo ninja install
export LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH
```

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 3. Start the MQTT Broker

```bash
docker-compose up -d
```

### 4. Run the system (3 terminals)

```bash
# Terminal 1 — Cloud Server
python cloud_server.py

# Terminal 2 — PQC Gateway
python gateway.py

# Terminal 3 — IoT Sensor Node
python iot_node.py
```

## Expected Output

1. **Cloud Server** generates ML-KEM-512 keypair and publishes the public key.
2. **Gateway** receives the public key, performs encapsulation, and sends ciphertext back.
3. Both sides derive the **same shared secret** (verify by comparing the hex strings).
4. **IoT Node** publishes plaintext sensor data to `local/data`.
5. **Gateway** encrypts the data with AES-256-GCM and forwards it to `cloud/data`.
6. **Cloud Server** decrypts and prints the original sensor readings.

## Performance Metrics

Press `Ctrl+C` on the Cloud Server or Gateway to print a performance summary including:
- ML-KEM KeyGen / Encap / Decap latency (ms)
- AES-GCM encrypt / decrypt average latency (ms)
- Public key and ciphertext sizes (bytes)
- Bandwidth overhead per message

## Project Structure

```
pqc-iot-gateway/
├── docker-compose.yml       # Mosquitto MQTT broker
├── mosquitto/
│   └── mosquitto.conf       # Broker configuration
├── iot_node.py              # Simulated IoT sensor
├── gateway.py               # PQC edge security gateway
├── cloud_server.py          # Cloud data receiver
├── requirements.txt         # Python dependencies
└── README.md                # This file
```
