"""
IoT Sensor Node (Simulated)
============================
Simulates a resource-constrained IoT sensor device.
Publishes plaintext temperature & humidity JSON data to the trusted
local network topic `local/data` every 3 seconds.

This node has NO knowledge of any cryptographic operations — all security
is transparently handled by the PQC Gateway sitting between it and the cloud.
"""

import json
import time
import random
import os

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BROKER_HOST = os.environ.get("MQTT_BROKER_HOST", "localhost")
BROKER_PORT = 1883
DEVICE_ID = "sensor-01"
PUBLISH_TOPIC = "local/data"
PUBLISH_INTERVAL = 3  # seconds


def on_connect(client, userdata, flags, reason_code, properties):
    """Callback when the client connects to the MQTT broker."""
    if reason_code == 0:
        print(f"[IoT Node] Connected to MQTT Broker at {BROKER_HOST}:{BROKER_PORT}")
    else:
        print(f"[IoT Node] Connection failed with code {reason_code}")


def generate_sensor_data() -> dict:
    """Generate a simulated sensor reading with realistic ranges."""
    return {
        "device_id": DEVICE_ID,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "temp": round(random.uniform(18.0, 32.0), 2),
        "humidity": round(random.uniform(30.0, 80.0), 2),
    }


def main():
    client = mqtt.Client(callback_api_version=CallbackAPIVersion.VERSION2, client_id="iot-sensor-node")
    client.on_connect = on_connect
    client.connect(BROKER_HOST, BROKER_PORT, keepalive=60)
    client.loop_start()

    print(f"[IoT Node] Publishing sensor data to '{PUBLISH_TOPIC}' every {PUBLISH_INTERVAL}s ...")
    print("-" * 60)

    try:
        while True:
            data = generate_sensor_data()
            payload = json.dumps(data)
            client.publish(PUBLISH_TOPIC, payload)
            print(f"[IoT Node] Published: {payload}")
            time.sleep(PUBLISH_INTERVAL)
    except KeyboardInterrupt:
        print("\n[IoT Node] Shutting down.")
    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
