"""
Адаптивный криптографический модуль (Глава 2.2 диссертации).

Реализует:
- ECDHE (secp256r1/P-256) для обмена ключами с PFS
- AES-128-GCM / AES-256-GCM для шифрования данных
- ECDSA для цифровых подписей
- HKDF (SHA-256) для деривации ключей
- Динамическую ротацию ключей по сигналу от IDS/Orchestrator
"""

from __future__ import annotations

import hashlib
import os
import time
from datetime import datetime
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .models import CipherSuite, CryptoSession, KeyRotationEvent, SecurityProfile


class AdaptiveCryptoEngine:
    """
    Адаптивный криптографический движок.
    
    Соответствует Таблице 2.2 диссертации:
    - ECDHE на secp256r1 для обмена ключами
    - AES-GCM для шифрования канала
    - SHA-256 для HMAC/KDF
    - Адаптивное переключение cipher suite по профилю безопасности
    """

    # Маппинг профилей на параметры (Таблица 2.7)
    PROFILE_PARAMS = {
        SecurityProfile.NORMAL: {
            "cipher": CipherSuite.AES_128_GCM,
            "key_bits": 128,
            "rotation_interval": 3600,  # 1 час
        },
        SecurityProfile.ELEVATED: {
            "cipher": CipherSuite.AES_256_GCM,
            "key_bits": 256,
            "rotation_interval": 900,  # 15 мин
        },
        SecurityProfile.CRITICAL: {
            "cipher": CipherSuite.AES_256_GCM,
            "key_bits": 256,
            "rotation_interval": 300,  # 5 мин
        },
        SecurityProfile.LEGACY: {
            "cipher": CipherSuite.AES_128_GCM,
            "key_bits": 128,
            "rotation_interval": 7200,  # 2 часа
        },
    }

    def __init__(self):
        self.sessions: dict[str, _CryptoSessionState] = {}
        self.rotation_log: list[KeyRotationEvent] = []
        self._generate_identity_key()

    def _generate_identity_key(self):
        """Генерация долгосрочного ключа идентификации (ECDSA)."""
        self.identity_key = ec.generate_private_key(ec.SECP256R1())
        self.identity_public_key = self.identity_key.public_key()

    def get_public_key_pem(self) -> str:
        """Получить публичный ключ в PEM формате."""
        return self.identity_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()

    def create_session(
        self,
        device_id: str,
        profile: SecurityProfile = SecurityProfile.NORMAL,
    ) -> CryptoSession:
        """
        Создание новой криптосессии (Фаза Handshake, Таблица 2.3).
        
        1. Генерируем эфемерный ECDH ключ (PFS)
        2. Вычисляем shared secret
        3. Деривируем сессионный AES ключ через HKDF
        """
        params = self.PROFILE_PARAMS[profile]

        # Эфемерный ключ для ECDHE (PFS)
        ephemeral_key = ec.generate_private_key(ec.SECP256R1())
        # Имитация peer key (в реальной системе приходит от устройства)
        peer_ephemeral = ec.generate_private_key(ec.SECP256R1())

        # ECDH: вычисление общего секрета
        shared_secret = ephemeral_key.exchange(ec.ECDH(), peer_ephemeral.public_key())

        # HKDF: деривация сессионного ключа
        key_length = params["key_bits"] // 8
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=None,
            info=b"iiot-session-key",
        ).derive(shared_secret)

        session = CryptoSession(
            device_id=device_id,
            cipher_suite=params["cipher"],
            key_size=params["key_bits"],
        )

        self.sessions[session.session_id] = _CryptoSessionState(
            session=session,
            key=session_key,
            profile=profile,
            rotation_interval=params["rotation_interval"],
        )

        return session

    def encrypt(self, session_id: str, plaintext: bytes, associated_data: bytes = b"") -> dict:
        """
        Шифрование данных (Data Record, шаг 6 из Таблицы 2.3).
        AES-GCM обеспечивает конфиденциальность + целостность (AEAD).
        """
        state = self.sessions.get(session_id)
        if not state:
            raise ValueError(f"Session {session_id} not found")

        nonce = os.urandom(12)  # 96-bit nonce для GCM
        aesgcm = AESGCM(state.key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data or None)

        state.message_count += 1

        return {
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "associated_data": associated_data.hex(),
            "sequence_number": state.message_count,
            "cipher_suite": state.session.cipher_suite.value,
        }

    def decrypt(self, session_id: str, nonce_hex: str, ciphertext_hex: str, 
                associated_data_hex: str = "") -> bytes:
        """Расшифрование данных с проверкой целостности (AES-GCM auth tag)."""
        state = self.sessions.get(session_id)
        if not state:
            raise ValueError(f"Session {session_id} not found")

        nonce = bytes.fromhex(nonce_hex)
        ciphertext = bytes.fromhex(ciphertext_hex)
        ad = bytes.fromhex(associated_data_hex) if associated_data_hex else None

        aesgcm = AESGCM(state.key)
        return aesgcm.decrypt(nonce, ciphertext, ad)

    def rotate_keys(self, session_id: str, reason: str = "scheduled") -> KeyRotationEvent:
        """
        Ротация сессионных ключей (Key Update, шаг 7 из Таблицы 2.3).
        Генерирует новый эфемерный ключ ECDH и деривирует новый сессионный ключ.
        """
        state = self.sessions.get(session_id)
        if not state:
            raise ValueError(f"Session {session_id} not found")

        old_cipher = state.session.cipher_suite
        params = self.PROFILE_PARAMS[state.profile]

        # Новый ECDHE обмен
        new_ephemeral = ec.generate_private_key(ec.SECP256R1())
        peer_ephemeral = ec.generate_private_key(ec.SECP256R1())
        shared_secret = new_ephemeral.exchange(ec.ECDH(), peer_ephemeral.public_key())

        key_length = params["key_bits"] // 8
        state.key = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=None,
            info=b"iiot-session-key-rotated",
        ).derive(shared_secret)

        state.session.rotation_count += 1
        state.session.last_key_rotation = datetime.utcnow()

        event = KeyRotationEvent(
            session_id=session_id,
            old_cipher=old_cipher,
            new_cipher=params["cipher"],
            reason=reason,
        )
        self.rotation_log.append(event)
        return event

    def upgrade_security(self, session_id: str, new_profile: SecurityProfile) -> KeyRotationEvent:
        """
        Адаптивное переключение (ChangeCipherSpec, шаг 8 из Таблицы 2.3).
        Вызывается Security Orchestrator при изменении уровня угрозы.
        """
        state = self.sessions.get(session_id)
        if not state:
            raise ValueError(f"Session {session_id} not found")

        old_cipher = state.session.cipher_suite
        new_params = self.PROFILE_PARAMS[new_profile]

        state.profile = new_profile
        state.session.cipher_suite = new_params["cipher"]
        state.session.key_size = new_params["key_bits"]
        state.rotation_interval = new_params["rotation_interval"]

        # Принудительная ротация с новыми параметрами
        return self.rotate_keys(session_id, reason=f"profile_upgrade_to_{new_profile.value}")

    def sign_data(self, data: bytes) -> bytes:
        """Подпись данных с помощью ECDSA (аутентификация сторон)."""
        return self.identity_key.sign(data, ec.ECDSA(hashes.SHA256()))

    def compute_firmware_hash(self, firmware_data: bytes) -> str:
        """Хеширование прошивки (SHA-256) для проверки целостности (Secure Boot)."""
        return hashlib.sha256(firmware_data).hexdigest()

    def get_sessions_info(self) -> list[CryptoSession]:
        return [s.session for s in self.sessions.values()]

    def get_rotation_log(self) -> list[KeyRotationEvent]:
        return self.rotation_log

    def check_rotation_needed(self) -> list[str]:
        """Проверка необходимости плановой ротации ключей."""
        needs_rotation = []
        now = time.time()
        for sid, state in self.sessions.items():
            elapsed = now - state.session.last_key_rotation.timestamp()
            if elapsed >= state.rotation_interval:
                needs_rotation.append(sid)
        return needs_rotation


class _CryptoSessionState:
    """Внутреннее состояние криптосессии."""

    def __init__(
        self,
        session: CryptoSession,
        key: bytes,
        profile: SecurityProfile,
        rotation_interval: int,
    ):
        self.session = session
        self.key = key
        self.profile = profile
        self.rotation_interval = rotation_interval
        self.message_count = 0
