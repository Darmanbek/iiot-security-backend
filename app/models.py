"""
Pydantic модели данных для IIoT Security Platform.
Основаны на структуре диссертации: Node → Gateway → Orchestrator.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ─── Enums ────────────────────────────────────────────────────────────────────

class DeviceType(str, Enum):
    SENSOR = "sensor"
    ACTUATOR = "actuator"
    PLC = "plc"
    GATEWAY = "gateway"


class DeviceStatus(str, Enum):
    ONLINE = "online"
    OFFLINE = "offline"
    COMPROMISED = "compromised"
    QUARANTINED = "quarantined"


class ThreatLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityProfile(str, Enum):
    """Профили безопасности из Таблицы 2.7 диссертации."""
    NORMAL = "normal"
    ELEVATED = "elevated"
    CRITICAL = "critical"
    LEGACY = "legacy"


class AlertType(str, Enum):
    SIGNATURE = "signature"
    ANOMALY = "anomaly"
    CORRELATION = "correlation"


class AttackType(str, Enum):
    REPLAY = "replay"
    DOS_FLOOD = "dos_flood"
    MITM = "mitm"
    PORT_SCAN = "port_scan"
    MODBUS_INJECTION = "modbus_injection"


class CipherSuite(str, Enum):
    """Cipher suites из Таблицы 2.7."""
    AES_128_GCM = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
    AES_256_GCM = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"


# ─── Device Models ────────────────────────────────────────────────────────────

class DeviceInfo(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    name: str
    device_type: DeviceType
    status: DeviceStatus = DeviceStatus.ONLINE
    ip_address: str
    zone: str = "production"
    security_profile: SecurityProfile = SecurityProfile.NORMAL
    cipher_suite: CipherSuite = CipherSuite.AES_128_GCM
    last_seen: datetime = Field(default_factory=datetime.utcnow)
    firmware_version: str = "1.0.0"
    firmware_hash: Optional[str] = None


class TelemetryData(BaseModel):
    """Данные телеметрии от IoT-устройства."""
    device_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    temperature: Optional[float] = None
    humidity: Optional[float] = None
    pressure: Optional[float] = None
    voltage: Optional[float] = None
    cpu_usage: Optional[float] = None
    memory_usage: Optional[float] = None
    packet_count: int = 0
    is_encrypted: bool = True


# ─── IDS Models ───────────────────────────────────────────────────────────────

class NetworkPacket(BaseModel):
    """Метаданные сетевого пакета для IDS-анализа."""
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str = "TCP"
    packet_size: int
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    payload_preview: Optional[str] = None
    is_modbus: bool = False
    modbus_function_code: Optional[int] = None


class IDSAlert(BaseModel):
    """Алерт от системы обнаружения вторжений."""
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    alert_type: AlertType
    threat_level: ThreatLevel
    source_ip: str
    target_ip: Optional[str] = None
    description: str
    device_id: Optional[str] = None
    is_resolved: bool = False
    action_taken: Optional[str] = None
    confidence: float = 0.0


# ─── Crypto Models ────────────────────────────────────────────────────────────

class CryptoSession(BaseModel):
    """Сессия криптографического протокола (Глава 2.2)."""
    session_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    device_id: str
    cipher_suite: CipherSuite
    key_size: int = 128
    created_at: datetime = Field(default_factory=datetime.utcnow)
    last_key_rotation: datetime = Field(default_factory=datetime.utcnow)
    rotation_count: int = 0
    is_active: bool = True
    pfs_enabled: bool = True  # Perfect Forward Secrecy


class KeyRotationEvent(BaseModel):
    session_id: str
    old_cipher: CipherSuite
    new_cipher: CipherSuite
    reason: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)


# ─── Orchestrator Models ─────────────────────────────────────────────────────

class SecurityPolicy(BaseModel):
    """Политика безопасности от Security Orchestrator."""
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    name: str
    description: str
    threat_level_trigger: ThreatLevel
    actions: list[str]
    is_active: bool = True
    auto_execute: bool = True


class PlaybookAction(BaseModel):
    """Действие из playbook оркестратора (Таблица 2.5)."""
    action_type: str
    target_device_id: Optional[str] = None
    target_ip: Optional[str] = None
    parameters: dict = Field(default_factory=dict)
    executed_at: datetime = Field(default_factory=datetime.utcnow)
    success: bool = True


class OrchestratorEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    event_type: str
    description: str
    trigger_alert_id: Optional[str] = None
    actions_taken: list[PlaybookAction] = Field(default_factory=list)


# ─── Attack Simulator Models ─────────────────────────────────────────────────

class AttackConfig(BaseModel):
    """Конфигурация симулированной атаки."""
    attack_type: AttackType
    target_ip: str = "192.168.1.100"
    intensity: int = Field(default=5, ge=1, le=10)
    duration_seconds: int = Field(default=10, ge=1, le=60)


class AttackResult(BaseModel):
    attack_type: AttackType
    started_at: datetime
    ended_at: datetime
    packets_sent: int
    detected: bool
    detection_time_ms: Optional[float] = None
    alert_id: Optional[str] = None


# ─── Dashboard Models ─────────────────────────────────────────────────────────

class DashboardStats(BaseModel):
    total_devices: int = 0
    online_devices: int = 0
    quarantined_devices: int = 0
    active_alerts: int = 0
    resolved_alerts: int = 0
    active_sessions: int = 0
    key_rotations_24h: int = 0
    avg_detection_time_ms: float = 0.0
    current_threat_level: ThreatLevel = ThreatLevel.LOW
    packets_analyzed: int = 0


class TimeSeriesPoint(BaseModel):
    timestamp: datetime
    value: float
    label: Optional[str] = None
