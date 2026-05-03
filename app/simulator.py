"""
Симулятор IoT-устройств и атак (Глава 3.1).
Генерирует телеметрию и имитирует атаки для тестирования IDS.
"""
from __future__ import annotations
import random, time
from datetime import datetime
from .models import (
    AttackConfig, AttackResult, AttackType, NetworkPacket, TelemetryData,
)


class NodeSimulator:
    """Симулятор IoT-узлов (ESP32, датчики, ПЛК)."""

    DEVICE_PROFILES = {
        "node-01": {"temp": (20, 30), "hum": (40, 60), "ip": "192.168.1.10"},
        "node-02": {"temp": (15, 25), "press": (1.0, 1.5), "ip": "192.168.1.11"},
        "node-03": {"volt": (220, 240), "ip": "192.168.1.20"},
        "plc-01": {"cpu": (10, 40), "mem": (20, 50), "ip": "192.168.1.100"},
        "gw-01": {"cpu": (5, 30), "mem": (30, 60), "ip": "192.168.1.1"},
    }

    def generate_telemetry(self, device_id: str) -> TelemetryData:
        profile = self.DEVICE_PROFILES.get(device_id, {"ip": "192.168.1.99"})
        data = TelemetryData(device_id=device_id, packet_count=random.randint(10, 100))
        if "temp" in profile:
            data.temperature = round(random.uniform(*profile["temp"]), 1)
        if "hum" in profile:
            data.humidity = round(random.uniform(*profile["hum"]), 1)
        if "press" in profile:
            data.pressure = round(random.uniform(*profile["press"]), 3)
        if "volt" in profile:
            data.voltage = round(random.uniform(*profile["volt"]), 1)
        if "cpu" in profile:
            data.cpu_usage = round(random.uniform(*profile["cpu"]), 1)
        if "mem" in profile:
            data.memory_usage = round(random.uniform(*profile["mem"]), 1)
        return data

    def generate_normal_traffic(self, count: int = 10) -> list[NetworkPacket]:
        packets = []
        for _ in range(count):
            src_dev = random.choice(list(self.DEVICE_PROFILES.values()))
            packets.append(NetworkPacket(
                source_ip=src_dev["ip"],
                dest_ip="192.168.1.1",
                source_port=random.randint(49152, 65535),
                dest_port=random.choice([502, 1883, 8883, 4840]),
                protocol=random.choice(["TCP", "UDP"]),
                packet_size=random.randint(64, 512),
                is_modbus=random.random() < 0.3,
                modbus_function_code=random.choice([3, 4, 6, 16]) if random.random() < 0.3 else None,
            ))
        return packets


class AttackSimulator:
    """Симулятор атак для тестирования IDS (Глава 3.1)."""

    def simulate_attack(self, config: AttackConfig) -> tuple[list[NetworkPacket], AttackResult]:
        handlers = {
            AttackType.REPLAY: self._replay_attack,
            AttackType.DOS_FLOOD: self._dos_flood,
            AttackType.MITM: self._mitm_attack,
            AttackType.PORT_SCAN: self._port_scan,
            AttackType.MODBUS_INJECTION: self._modbus_injection,
        }
        handler = handlers.get(config.attack_type, self._dos_flood)
        start = datetime.utcnow()
        packets = handler(config)
        end = datetime.utcnow()
        return packets, AttackResult(
            attack_type=config.attack_type, started_at=start, ended_at=end,
            packets_sent=len(packets), detected=False)

    def _replay_attack(self, config: AttackConfig) -> list[NetworkPacket]:
        template = NetworkPacket(
            source_ip="10.0.0.99", dest_ip=config.target_ip,
            source_port=12345, dest_port=1883,
            packet_size=128, payload_preview="REPLAY_DATA_CAPTURE")
        return [template.model_copy() for _ in range(config.intensity * 5)]

    def _dos_flood(self, config: AttackConfig) -> list[NetworkPacket]:
        return [NetworkPacket(
            source_ip=f"10.0.{random.randint(0,255)}.{random.randint(1,254)}",
            dest_ip=config.target_ip,
            source_port=random.randint(1024, 65535),
            dest_port=random.choice([502, 1883, 80]),
            packet_size=random.randint(1000, 9000),
            protocol="UDP",
        ) for _ in range(config.intensity * 20)]

    def _mitm_attack(self, config: AttackConfig) -> list[NetworkPacket]:
        packets = []
        for _ in range(config.intensity * 3):
            packets.append(NetworkPacket(
                source_ip="10.0.0.99", dest_ip=config.target_ip,
                source_port=random.randint(1024, 65535), dest_port=1883,
                packet_size=random.randint(64, 256),
                payload_preview="MODIFIED_TELEMETRY"))
        return packets

    def _port_scan(self, config: AttackConfig) -> list[NetworkPacket]:
        return [NetworkPacket(
            source_ip="10.0.0.99", dest_ip=config.target_ip,
            source_port=54321, dest_port=port,
            packet_size=64, protocol="TCP",
        ) for port in range(1, min(config.intensity * 50, 1000))]

    def _modbus_injection(self, config: AttackConfig) -> list[NetworkPacket]:
        return [NetworkPacket(
            source_ip="10.0.0.99", dest_ip=config.target_ip,
            source_port=random.randint(1024, 65535), dest_port=502,
            packet_size=random.randint(64, 256),
            is_modbus=True, modbus_function_code=random.choice([8, 43, 127]),
        ) for _ in range(config.intensity * 3)]
