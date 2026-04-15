#!/bin/bash
# =============================================================================
# PQC IoT Security Gateway — One-Click Setup Script
# =============================================================================
# Run this script in Ubuntu / WSL2 to install all dependencies.
# Usage: chmod +x setup.sh && sudo ./setup.sh
# =============================================================================

set -e

echo "============================================================"
echo "  PQC IoT Security Gateway — Environment Setup"
echo "============================================================"

# 1. System packages
echo "[1/5] Installing system packages ..."
apt-get update -qq
apt-get install -y -qq cmake gcc g++ ninja-build mosquitto mosquitto-clients python3-pip

# 2. Configure Mosquitto
echo "[2/5] Configuring Mosquitto ..."
cat > /etc/mosquitto/conf.d/pqc-gateway.conf <<EOF
listener 1883
allow_anonymous true
EOF
systemctl enable mosquitto
systemctl restart mosquitto || service mosquitto restart || mosquitto -d
echo "  Mosquitto is running on port 1883"

# 3. Build liboqs from source
echo "[3/5] Building liboqs (C library) from source ..."
if [ ! -d "/tmp/liboqs" ]; then
    git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs
fi
cd /tmp/liboqs
mkdir -p build && cd build
cmake -GNinja .. -DCMAKE_INSTALL_PREFIX=/usr/local
ninja
ninja install
ldconfig
echo "  liboqs installed at /usr/local/lib"

# 4. Set library path
echo "[4/5] Configuring library path ..."
if ! grep -q "liboqs" /etc/ld.so.conf.d/liboqs.conf 2>/dev/null; then
    echo "/usr/local/lib" > /etc/ld.so.conf.d/liboqs.conf
    ldconfig
fi
echo "  LD_LIBRARY_PATH configured"

# 5. Install Python packages
echo "[5/5] Installing Python packages ..."
pip3 install paho-mqtt cryptography liboqs-python

echo ""
echo "============================================================"
echo "  Setup Complete! Run the verification test:"
echo "    python3 test_crypto.py"
echo ""
echo "  Then run the full system (3 terminals):"
echo "    Terminal 1: python3 cloud_server.py"
echo "    Terminal 2: python3 gateway.py"
echo "    Terminal 3: python3 iot_node.py"
echo "============================================================"
