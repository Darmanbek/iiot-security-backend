"""
Гибридная IDS (Глава 2.3 диссертации).
Сигнатурный + ML (Isolation Forest) + корреляционный анализ.
"""
from __future__ import annotations
import random, time
from collections import deque
from datetime import datetime
from typing import Optional
import numpy as np
from sklearn.ensemble import IsolationForest
from .models import AlertType, IDSAlert, NetworkPacket, ThreatLevel


class HybridIDSEngine:
    SIGNATURES = {
        "port_scan": {
            "desc": "Обнаружено сканирование портов",
            "check": lambda pkts: _detect_port_scan(pkts),
            "level": ThreatLevel.MEDIUM,
        },
        "modbus_injection": {
            "desc": "Подозрительная Modbus команда (FC 8)",
            "check": lambda pkts: any(p.is_modbus and p.modbus_function_code in (8, 43) for p in pkts),
            "level": ThreatLevel.HIGH,
        },
        "dos_flood": {
            "desc": "DoS-флудинг: превышен порог пакетов",
            "check": lambda pkts: len(pkts) > 100,
            "level": ThreatLevel.HIGH,
        },
        "replay_attack": {
            "desc": "Replay-атака: дублирующиеся пакеты",
            "check": lambda pkts: _detect_replay(pkts),
            "level": ThreatLevel.HIGH,
        },
    }

    def __init__(self):
        self.alerts: list[IDSAlert] = []
        self.packet_buffer: deque[NetworkPacket] = deque(maxlen=500)
        self.packets_analyzed = 0
        self.anomaly_model = IsolationForest(n_estimators=100, contamination=0.1, random_state=42)
        self._is_trained = False
        self._train_with_normal_data()

    def _train_with_normal_data(self):
        np.random.seed(42)
        data = []
        for _ in range(500):
            data.append([
                np.random.normal(256, 50),
                np.random.normal(10, 2),
                np.random.normal(100, 15),
                random.choice([502, 1883, 8883, 4840]),
            ])
        self.anomaly_model.fit(data)
        self._is_trained = True

    def analyze_packet(self, packet: NetworkPacket) -> Optional[IDSAlert]:
        self.packet_buffer.append(packet)
        self.packets_analyzed += 1
        for check in [self._signature_check, self._ml_check, self._correlation_check]:
            alert = check(packet)
            if alert:
                self.alerts.append(alert)
                # Ротация: храним только последние 500 алертов
                if len(self.alerts) > 500:
                    self.alerts = self.alerts[-500:]
                return alert
        return None

    def analyze_batch(self, packets: list[NetworkPacket]) -> list[IDSAlert]:
        return [a for p in packets if (a := self.analyze_packet(p))]

    def _signature_check(self, packet: NetworkPacket) -> Optional[IDSAlert]:
        recent = list(self.packet_buffer)[-50:]
        for name, sig in self.SIGNATURES.items():
            try:
                if sig["check"](recent):
                    return IDSAlert(alert_type=AlertType.SIGNATURE, threat_level=sig["level"],
                        source_ip=packet.source_ip, target_ip=packet.dest_ip,
                        description=f"[Сигнатура: {name}] {sig['desc']}", confidence=0.95)
            except Exception:
                continue
        return None

    def _ml_check(self, packet: NetworkPacket) -> Optional[IDSAlert]:
        if not self._is_trained:
            return None
        recent_times = [p.timestamp.timestamp() for p in list(self.packet_buffer)[-20:]]
        freq = len(recent_times) / max(max(recent_times) - min(recent_times), 0.001) if len(recent_times) >= 2 else 10.0
        if len(recent_times) >= 2:
            intervals = [recent_times[i] - recent_times[i-1] for i in range(1, len(recent_times))]
            avg_int = np.mean(intervals) * 1000
        else:
            avg_int = 100.0
        features = np.array([[packet.packet_size, freq, avg_int, packet.dest_port]])
        pred = self.anomaly_model.predict(features)
        score = self.anomaly_model.decision_function(features)[0]
        if pred[0] == -1:
            conf = min(1.0, abs(score) * 2)
            return IDSAlert(alert_type=AlertType.ANOMALY,
                threat_level=ThreatLevel.HIGH if conf > 0.7 else ThreatLevel.MEDIUM,
                source_ip=packet.source_ip, target_ip=packet.dest_ip,
                description=f"[ML] Аномалия: size={packet.packet_size}B, freq={freq:.1f}, port={packet.dest_port}, score={score:.3f}",
                confidence=round(conf, 3))
        return None

    def _correlation_check(self, _packet=None) -> Optional[IDSAlert]:
        recent = [a for a in self.alerts[-20:] if not a.is_resolved]
        if len(recent) < 3:
            return None
        counts: dict[str, int] = {}
        for a in recent:
            counts[a.source_ip] = counts.get(a.source_ip, 0) + 1
        for ip, c in counts.items():
            if c >= 3:
                return IDSAlert(alert_type=AlertType.CORRELATION, threat_level=ThreatLevel.CRITICAL,
                    source_ip=ip, description=f"[Корреляция] Многоэтапная атака с {ip}: {c} инцидентов. APT?",
                    confidence=0.85)
        return None

    def get_alerts(self, limit=50): return self.alerts[-limit:]
    def get_active_alerts(self): return [a for a in self.alerts if not a.is_resolved]

    def resolve_alert(self, alert_id: str, action="resolved") -> bool:
        for a in self.alerts:
            if a.id == alert_id:
                a.is_resolved = True
                a.action_taken = action
                return True
        return False

    def get_stats(self):
        return {
            "total_alerts": len(self.alerts),
            "active_alerts": len([a for a in self.alerts if not a.is_resolved]),
            "packets_analyzed": self.packets_analyzed,
            "signature_alerts": sum(1 for a in self.alerts if a.alert_type == AlertType.SIGNATURE),
            "anomaly_alerts": sum(1 for a in self.alerts if a.alert_type == AlertType.ANOMALY),
            "correlation_alerts": sum(1 for a in self.alerts if a.alert_type == AlertType.CORRELATION),
        }


def _detect_port_scan(pkts):
    if len(pkts) < 5: return False
    src: dict[str, set] = {}
    for p in pkts:
        src.setdefault(p.source_ip, set()).add(p.dest_port)
    return any(len(v) > 10 for v in src.values())


def _detect_replay(pkts):
    if len(pkts) < 3: return False
    seen, dups = set(), 0
    for p in pkts:
        k = (p.source_ip, p.dest_ip, p.source_port, p.dest_port, p.packet_size, p.payload_preview)
        if k in seen: dups += 1
        seen.add(k)
    return dups > 5
