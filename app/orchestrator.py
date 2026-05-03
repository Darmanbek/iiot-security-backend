"""
Security Orchestrator (Глава 2.1, Таблица 2.5).
Центральный модуль координации и автоматического реагирования.
"""
from __future__ import annotations
from datetime import datetime
from typing import Optional
from .models import (
    DeviceInfo, DeviceStatus, IDSAlert, ThreatLevel, SecurityProfile,
    OrchestratorEvent, PlaybookAction, SecurityPolicy, DashboardStats,
    CipherSuite, TelemetryData, TimeSeriesPoint,
)
from .crypto_engine import AdaptiveCryptoEngine
from .ids_engine import HybridIDSEngine


class SecurityOrchestrator:
    """Playbook-driven orchestrator (Таблица 2.5)."""

    def __init__(self, crypto: AdaptiveCryptoEngine, ids: HybridIDSEngine):
        self.crypto = crypto
        self.ids = ids
        self.devices: dict[str, DeviceInfo] = {}
        self.events: list[OrchestratorEvent] = []
        self.blocked_ips: set[str] = set()
        self.telemetry_history: list[TelemetryData] = []
        self.threat_level = ThreatLevel.LOW
        self._init_default_devices()
        self._init_policies()

    def _init_default_devices(self):
        defaults = [
            DeviceInfo(id="node-01", name="Датчик температуры", device_type="sensor",
                       ip_address="192.168.1.10", zone="production", firmware_version="1.2.3"),
            DeviceInfo(id="node-02", name="Датчик давления", device_type="sensor",
                       ip_address="192.168.1.11", zone="production", firmware_version="1.2.3"),
            DeviceInfo(id="node-03", name="Привод клапана", device_type="actuator",
                       ip_address="192.168.1.20", zone="production", firmware_version="2.0.1"),
            DeviceInfo(id="plc-01", name="ПЛК Siemens S7", device_type="plc",
                       ip_address="192.168.1.100", zone="control", firmware_version="4.5.0"),
            DeviceInfo(id="gw-01", name="Edge Gateway RPi4", device_type="gateway",
                       ip_address="192.168.1.1", zone="edge", firmware_version="3.1.0"),
        ]
        for d in defaults:
            self.devices[d.id] = d
            self.crypto.create_session(d.id, SecurityProfile.NORMAL)

    def _init_policies(self):
        self.policies: list[SecurityPolicy] = [
            SecurityPolicy(name="Block Port Scanner", description="Блокировка IP при сканировании портов",
                threat_level_trigger=ThreatLevel.MEDIUM, actions=["block_ip", "notify"]),
            SecurityPolicy(name="Isolate Compromised", description="Изоляция скомпрометированных устройств",
                threat_level_trigger=ThreatLevel.HIGH, actions=["quarantine_device", "rotate_keys", "upgrade_cipher"]),
            SecurityPolicy(name="Emergency Response", description="Экстренное реагирование на критические угрозы",
                threat_level_trigger=ThreatLevel.CRITICAL, actions=["quarantine_device", "block_ip", "rotate_all_keys", "upgrade_all_ciphers"]),
        ]

    def process_alert(self, alert: IDSAlert) -> OrchestratorEvent:
        """Обработка алерта от IDS → запуск playbook (Таблица 2.5)."""
        actions: list[PlaybookAction] = []
        matching = [p for p in self.policies if p.is_active and self._threat_ge(alert.threat_level, p.threat_level_trigger)]

        for policy in matching:
            for action_name in policy.actions:
                result = self._execute_action(action_name, alert)
                if result:
                    actions.append(result)

        self._update_threat_level(alert.threat_level)

        event = OrchestratorEvent(
            event_type=f"playbook_{alert.threat_level.value}",
            description=f"Обработан алерт [{alert.alert_type.value}]: {alert.description[:80]}",
            trigger_alert_id=alert.id,
            actions_taken=actions,
        )
        self.events.append(event)
        # Ротация логов событий
        if len(self.events) > 500:
            self.events = self.events[-500:]
        return event

    def _execute_action(self, action_name: str, alert: IDSAlert) -> Optional[PlaybookAction]:
        handlers = {
            "block_ip": self._action_block_ip,
            "notify": self._action_notify,
            "quarantine_device": self._action_quarantine,
            "rotate_keys": self._action_rotate_keys,
            "upgrade_cipher": self._action_upgrade_cipher,
            "rotate_all_keys": self._action_rotate_all_keys,
            "upgrade_all_ciphers": self._action_upgrade_all_ciphers,
        }
        handler = handlers.get(action_name)
        if not handler:
            return None
        return handler(alert)

    def _action_block_ip(self, alert: IDSAlert) -> PlaybookAction:
        self.blocked_ips.add(alert.source_ip)
        return PlaybookAction(action_type="block_ip", target_ip=alert.source_ip,
            parameters={"ip": alert.source_ip, "rule": "iptables -A INPUT -s {} -j DROP".format(alert.source_ip)})

    def _action_notify(self, alert: IDSAlert) -> PlaybookAction:
        return PlaybookAction(action_type="notify",
            parameters={"message": f"Alert: {alert.description[:100]}", "channel": "admin_dashboard"})

    def _action_quarantine(self, alert: IDSAlert) -> PlaybookAction:
        device = self._find_device_by_ip(alert.source_ip) or self._find_device_by_ip(alert.target_ip)
        if device:
            device.status = DeviceStatus.QUARANTINED
            return PlaybookAction(action_type="quarantine_device", target_device_id=device.id,
                parameters={"vlan": "quarantine", "device": device.name})
        return PlaybookAction(action_type="quarantine_device", parameters={"status": "no_device_found"})

    def _action_rotate_keys(self, alert: IDSAlert) -> PlaybookAction:
        device = self._find_device_by_ip(alert.target_ip or alert.source_ip)
        if device:
            sessions = [s for s in self.crypto.get_sessions_info() if s.device_id == device.id]
            for s in sessions:
                self.crypto.rotate_keys(s.session_id, reason=f"ids_alert_{alert.id}")
        return PlaybookAction(action_type="rotate_keys",
            parameters={"reason": "ids_triggered", "alert_id": alert.id})

    def _action_upgrade_cipher(self, alert: IDSAlert) -> PlaybookAction:
        device = self._find_device_by_ip(alert.target_ip or alert.source_ip)
        if device:
            sessions = [s for s in self.crypto.get_sessions_info() if s.device_id == device.id]
            for s in sessions:
                self.crypto.upgrade_security(s.session_id, SecurityProfile.ELEVATED)
            device.security_profile = SecurityProfile.ELEVATED
            device.cipher_suite = CipherSuite.AES_256_GCM
        return PlaybookAction(action_type="upgrade_cipher", parameters={"new_profile": "elevated"})

    def _action_rotate_all_keys(self, alert: IDSAlert) -> PlaybookAction:
        for s in self.crypto.get_sessions_info():
            self.crypto.rotate_keys(s.session_id, reason=f"critical_alert_{alert.id}")
        return PlaybookAction(action_type="rotate_all_keys", parameters={"count": len(self.crypto.sessions)})

    def _action_upgrade_all_ciphers(self, alert: IDSAlert) -> PlaybookAction:
        for s in self.crypto.get_sessions_info():
            self.crypto.upgrade_security(s.session_id, SecurityProfile.CRITICAL)
        for d in self.devices.values():
            d.security_profile = SecurityProfile.CRITICAL
            d.cipher_suite = CipherSuite.AES_256_GCM
        return PlaybookAction(action_type="upgrade_all_ciphers", parameters={"profile": "critical"})

    def _find_device_by_ip(self, ip: Optional[str]) -> Optional[DeviceInfo]:
        if not ip: return None
        return next((d for d in self.devices.values() if d.ip_address == ip), None)

    def _threat_ge(self, a: ThreatLevel, b: ThreatLevel) -> bool:
        order = {ThreatLevel.LOW: 0, ThreatLevel.MEDIUM: 1, ThreatLevel.HIGH: 2, ThreatLevel.CRITICAL: 3}
        return order.get(a, 0) >= order.get(b, 0)

    def _update_threat_level(self, alert_level: ThreatLevel):
        if self._threat_ge(alert_level, self.threat_level):
            self.threat_level = alert_level

    def add_telemetry(self, data: TelemetryData):
        self.telemetry_history.append(data)
        if len(self.telemetry_history) > 1000:
            self.telemetry_history = self.telemetry_history[-500:]

    def get_dashboard_stats(self) -> DashboardStats:
        ids_stats = self.ids.get_stats()
        sessions = self.crypto.get_sessions_info()
        rotations = self.crypto.get_rotation_log()
        return DashboardStats(
            total_devices=len(self.devices),
            online_devices=sum(1 for d in self.devices.values() if d.status == DeviceStatus.ONLINE),
            quarantined_devices=sum(1 for d in self.devices.values() if d.status == DeviceStatus.QUARANTINED),
            active_alerts=ids_stats["active_alerts"],
            resolved_alerts=ids_stats["total_alerts"] - ids_stats["active_alerts"],
            active_sessions=len([s for s in sessions if s.is_active]),
            key_rotations_24h=len(rotations),
            current_threat_level=self.threat_level,
            packets_analyzed=ids_stats["packets_analyzed"],
        )

    def get_devices(self) -> list[DeviceInfo]: return list(self.devices.values())
    def get_events(self, limit=50) -> list[OrchestratorEvent]: return self.events[-limit:]
