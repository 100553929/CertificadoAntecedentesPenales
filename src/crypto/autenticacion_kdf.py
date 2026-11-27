"""
Módulo de autenticación de usuarios, derivación de claves (KDF) y 2FA TOTP.

Implementa:
- Derivación y verificación en tiempo constante de contraseñas mediante
  PBKDF2-HMAC-SHA256 (600.000 iteraciones y salt CSPRNG de 16 bytes).
- Separación criptográfica de subclaves mediante HKDF-SHA256 (K_db, K_hmac, K_totp).
- Segundo factor de autenticación (2FA) TOTP basado en HMAC-SHA256 con ventana
  temporal controlada y protección explícita frente a ataques de repetición (replay).
"""

import base64
import os
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from src.exceptions import ErrorAutenticacion, ErrorGestionClaves, ErrorValidacion
from src.logging_config import obtener_logger

_logger = obtener_logger("kdf")


class GestorAutenticacionKDF:
    """
    Gestiona el hash seguro de contraseñas y la derivación de claves simétricas
    en memoria RAM sin almacenar secretos en texto plano.
    """

    ALGORITMO_KDF = "PBKDF2-HMAC-SHA256"
    ALGORITMO_HKDF = "HKDF-SHA256"
    ITERACIONES_DEFECTO = 600_000
    MIN_ITERACIONES = 600_000
    TAMANO_SALT_BYTES = 16
    TAMANO_CLAVE_BYTES = 32


    @classmethod
    def generar_salt(cls, longitud: int = TAMANO_SALT_BYTES) -> bytes:
        """Genera un salt aleatorio criptográficamente seguro con os.urandom."""

        # Comprobación de parámetros
        if not isinstance(longitud, int) or longitud < cls.TAMANO_SALT_BYTES:
            raise ErrorValidacion(
                f"El salt debe tener al menos {cls.TAMANO_SALT_BYTES} bytes."
            )
        return os.urandom(longitud)


    @classmethod
    def derivar_clave(cls, contrasena: str, salt: bytes, iteraciones: int = ITERACIONES_DEFECTO, longitud: int = TAMANO_CLAVE_BYTES) -> bytes:
        """
        Deriva una clave de longitud fija en memoria RAM a partir de una contraseña
        y un salt mediante PBKDF2-HMAC-SHA256.
        """

        # Verificación de los parámetros de entrada
        if not isinstance(contrasena, str) or not contrasena:
            raise ErrorValidacion("La contraseña para derivación KDF no puede estar vacía.")
        
        if not isinstance(salt, bytes) or len(salt) < cls.TAMANO_SALT_BYTES:
            raise ErrorValidacion(f"El salt debe ser bytes de al menos {cls.TAMANO_SALT_BYTES} bytes.")
        
        if not isinstance(iteraciones, int) or iteraciones < cls.MIN_ITERACIONES:
            raise ErrorValidacion(f"El número de iteraciones PBKDF2 debe ser >= {cls.MIN_ITERACIONES}.")
        
        if not isinstance(longitud, int) or longitud < 16:
            raise ErrorValidacion("La longitud de clave derivada debe ser >= 16 bytes.")

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=longitud,
            salt=salt,
            iterations=iteraciones,
        )
        clave = kdf.derive(contrasena.encode("utf-8"))
        _logger.info(
            "Clave derivada en RAM | Algoritmo: %s | Iteraciones: %d | Longitud: %d bits",
            cls.ALGORITMO_KDF,
            iteraciones,
            longitud * 8,
        )
        return clave


    @classmethod
    def crear_hash_contrasena(cls, contrasena: str, iteraciones: int = ITERACIONES_DEFECTO) -> Dict[str, Any]:
        """
        Genera un salt CSPRNG único y calcula el digest PBKDF2-HMAC-SHA256
        listo para persistirse en users.json.
        """

        salt = cls.generar_salt(cls.TAMANO_SALT_BYTES)
        clave_derivada = cls.derivar_clave(
            contrasena=contrasena,
            salt=salt,
            iteraciones=iteraciones,
            longitud=cls.TAMANO_CLAVE_BYTES,
        )
        return {
            "algoritmo": cls.ALGORITMO_KDF,
            "iteraciones": iteraciones,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "hash_b64": base64.b64encode(clave_derivada).decode("ascii"),
        }


    @classmethod
    def verificar_contrasena(cls, contrasena: str, registro_hash: Dict[str, Any]) -> bool:
        """
        Verifica una contraseña frente a su registro PBKDF2 usando PBKDF2HMAC.verify()
        (comparación en tiempo constante). Devuelve True o False sin exponer secretos.
        """

        # COmprobación de contraseña y hast
        if not isinstance(contrasena, str) or not contrasena:
            return False
        if not isinstance(registro_hash, dict):
            return False

        try:
            algoritmo = registro_hash.get("algoritmo")
            iteraciones = int(registro_hash.get("iteraciones", 0))
            salt = base64.b64decode(registro_hash["salt_b64"], validate=True)
            hash_esperado = base64.b64decode(registro_hash["hash_b64"], validate=True)
        except (KeyError, TypeError, ValueError):
            _logger.warning("Verificación de contraseña RECHAZADA | Registro KDF corrupto")
            return False

        if algoritmo != cls.ALGORITMO_KDF or iteraciones < cls.MIN_ITERACIONES:
            _logger.warning(
                "Verificación de contraseña RECHAZADA | Parámetros KDF inseguros"
            )
            return False

        if len(salt) < cls.TAMANO_SALT_BYTES or len(hash_esperado) < 16:
            return False

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=len(hash_esperado),
            salt=salt,
            iterations=iteraciones,
        )
        try:
            kdf.verify(contrasena.encode("utf-8"), hash_esperado)
            _logger.info(
                "Autenticación contraseña OK | Algoritmo: %s | Iteraciones: %d",
                cls.ALGORITMO_KDF,
                iteraciones,
            )
            return True
        except InvalidKey:
            _logger.warning(
                "Autenticación contraseña RECHAZADA | Algoritmo: %s",
                cls.ALGORITMO_KDF,
            )
            return False


    @classmethod
    def ejecutar_verificacion_simulada(cls, iteraciones: int = ITERACIONES_DEFECTO) -> None:
        """
        Ejecuta una derivación ficticia equivalente cuando el usuario no existe
        para mitigar ataques de enumeración de cuentas por canal lateral temporal.
        """

        salt_ficticio = os.urandom(cls.TAMANO_SALT_BYTES)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=cls.TAMANO_CLAVE_BYTES,
            salt=salt_ficticio,
            iterations=max(iteraciones, cls.MIN_ITERACIONES),
        )
        kdf.derive(b"verificacion-simulada-tiempo-constante")


    @classmethod
    def derivar_subclave_hkdf(cls, clave_maestra: bytes, salt: bytes, info: bytes, longitud: int = TAMANO_CLAVE_BYTES) -> bytes:
        """
        Deriva una subclave independiente y específica de propósito a partir de la
        clave maestra utilizando HKDF-SHA256 (separación de dominios criptográficos).
        """

        if not isinstance(clave_maestra, bytes) or len(clave_maestra) < 32:
            raise ErrorGestionClaves(
                "La clave maestra para HKDF debe ser bytes de al menos 256 bits."
            )
        if not isinstance(salt, bytes) or len(salt) < cls.TAMANO_SALT_BYTES:
            raise ErrorGestionClaves(
                "El salt de HKDF debe ser bytes de al menos 16 bytes."
            )
        if not isinstance(info, bytes) or not info:
            raise ErrorGestionClaves("El parámetro de contexto 'info' de HKDF es obligatorio.")

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=longitud,
            salt=salt,
            info=info,
        )
        subclave = hkdf.derive(clave_maestra)
        _logger.info(
            "Subclave derivada en RAM | Algoritmo: %s | Longitud: %d bits | Contexto: %s",
            cls.ALGORITMO_HKDF,
            longitud * 8,
            info.decode("utf-8", errors="replace"),
        )
        return subclave



class GestorTOTP:
    """
    Segundo factor de autenticación (2FA) basado en TOTP (RFC 6238 / HMAC-SHA256)
    con ventana de tolerancia de +/-1 intervalo y bloqueo anti-repetición (anti-replay).
    """

    ALGORITMO = "TOTP-HMAC-SHA256"
    LONGITUD_SECRETO_BYTES = 32
    DIGITOS = 6
    PASO_SEGUNDOS = 30


    @classmethod
    def generar_secreto(cls) -> bytes:
        """Genera un secreto TOTP aleatorio de 256 bits mediante CSPRNG."""

        secreto = os.urandom(cls.LONGITUD_SECRETO_BYTES)
        _logger.info(
            "Secreto 2FA generado | Algoritmo: %s | Longitud: %d bits",
            cls.ALGORITMO,
            cls.LONGITUD_SECRETO_BYTES * 8,
        )
        return secreto


    @classmethod
    def _crear_instancia_totp(cls, secreto: bytes) -> TOTP:
        if not isinstance(secreto, bytes) or len(secreto) < 20:
            raise ErrorAutenticacion("El secreto TOTP es inválido.")
        return TOTP(
            key=secreto,
            length=cls.DIGITOS,
            algorithm=hashes.SHA256(),
            time_step=cls.PASO_SEGUNDOS,
        )


    @classmethod
    def generar_codigo(cls, secreto: bytes, timestamp: Optional[int] = None) -> str:
        """Genera el código TOTP de 6 dígitos para el instante indicado (o actual)."""

        instante = int(time.time()) if timestamp is None else int(timestamp)
        totp = cls._crear_instancia_totp(secreto)
        return totp.generate(instante).decode("ascii")


    @classmethod
    def verificar_codigo(cls, secreto: bytes, codigo: str, timestamp: Optional[int] = None, ventana: int = 1, ultimo_step_usado: Optional[int] = None) -> Tuple[bool, int]:
        """
        Verifica un código TOTP de 6 dígitos permitiendo una deriva máxima de
        +/- `ventana` pasos de 30s y rechazando cualquier código de un intervalo
        ya consumido (`step_coincidente <= ultimo_step_usado`).

        Devuelve `(True, step_coincidente)` si es válido, o lanza `ErrorAutenticacion`.
        """

        if not isinstance(codigo, str):
            raise ErrorAutenticacion("El código 2FA TOTP debe ser una cadena de 6 dígitos.")
        codigo_limpio = codigo.strip()
        if len(codigo_limpio) != cls.DIGITOS or not codigo_limpio.isdigit():
            raise ErrorAutenticacion("El código 2FA TOTP debe contener exactamente 6 dígitos.")
        if ventana < 0 or ventana > 2:
            raise ErrorValidacion("La ventana TOTP permitida debe estar entre 0 y 2.")

        instante = int(time.time()) if timestamp is None else int(timestamp)
        totp = cls._crear_instancia_totp(secreto)
        codigo_bytes = codigo_limpio.encode("ascii")

        for offset in range(-ventana, ventana + 1):
            instante_prueba = instante + (offset * cls.PASO_SEGUNDOS)
            if instante_prueba < 0:
                continue
            step_actual = instante_prueba // cls.PASO_SEGUNDOS
            try:
                totp.verify(codigo_bytes, instante_prueba)
            except InvalidToken:
                continue

            if ultimo_step_usado is not None and step_actual <= ultimo_step_usado:
                _logger.warning(
                    "Verificación 2FA RECHAZADA | Intento de repetición (replay) en step=%d",
                    step_actual,
                )
                raise ErrorAutenticacion(
                    "Código TOTP ya utilizado previamente (ataque de repetición bloqueado)."
                )

            _logger.info(
                "Verificación 2FA OK | Algoritmo: %s | Step: %d",
                cls.ALGORITMO,
                step_actual,
            )
            return True, step_actual

        _logger.warning("Verificación 2FA RECHAZADA | Código incorrecto o expirado")
        raise ErrorAutenticacion("Código 2FA TOTP inválido o expirado.")

    @classmethod
    def construir_uri_otpauth(cls, secreto: bytes, dni: str, emisor: str = "RegistroPenadosUC3M") -> str:
        """Construye la URI otpauth:// estándar para apps autenticadoras."""
        
        if not isinstance(secreto, bytes) or len(secreto) < 20:
            raise ErrorValidacion("Secreto TOTP inválido para construir URI.")
        secreto_b32 = base64.b32encode(secreto).decode("ascii").rstrip("=")
        etiqueta = quote(f"{emisor}:{dni}")
        emisor_q = quote(emisor)
        return (
            f"otpauth://totp/{etiqueta}"
            f"?secret={secreto_b32}&issuer={emisor_q}"
            f"&algorithm=SHA256&digits={cls.DIGITOS}&period={cls.PASO_SEGUNDOS}"
        )
