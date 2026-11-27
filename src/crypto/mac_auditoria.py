"""
Módulo de generación y verificación de etiquetas de autenticación de mensajes (MAC)
mediante HMAC-SHA256 con comparación en tiempo constante.

Protege la integridad y autenticidad del registro de auditoría en claro
y del ancla de cabeza contra alteraciones, reordenación y truncamiento.
"""

import os
from typing import Any, Dict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac

from src.exceptions import ErrorSeguridadMAC
from src.logging_config import obtener_logger
from src.validadores import serializar_json_canonico

_logger = obtener_logger("hmac")


class AutenticadorHMAC:
    """
    Implementación de HMAC-SHA256 con claves secretas de 256 bits y
    verificación en tiempo constante mediante hmac.HMAC.verify().
    """

    NOMBRE_ALGORITMO = "HMAC-SHA256"
    TAMANO_CLAVE_BYTES = 32  # 256 bits
    TAMANO_TAG_HEX = 64      # 32 bytes en hexadecimal
    HASH_GENESIS = "0" * 64


    @classmethod
    def _validar_clave(cls, clave: bytes) -> None:
        if not isinstance(clave, bytes) or len(clave) != cls.TAMANO_CLAVE_BYTES:
            raise ErrorSeguridadMAC(f"La clave HMAC debe ser bytes de exactamente {cls.TAMANO_CLAVE_BYTES} bytes (256 bits).")


    @classmethod
    def generar_clave(cls) -> bytes:
        """Genera una clave aleatoria de 256 bits para HMAC usando os.urandom."""

        clave = os.urandom(cls.TAMANO_CLAVE_BYTES)
        _logger.info(
            "Clave MAC generada | Algoritmo: %s | Longitud: %d bits | CSPRNG: os.urandom",
            cls.NOMBRE_ALGORITMO,
            cls.TAMANO_CLAVE_BYTES * 8,
        )
        return clave


    @classmethod
    def calcular_mac(cls, clave: bytes, mensaje: bytes) -> str:
        """Calcula la etiqueta HMAC-SHA256 de `mensaje` y la devuelve en hexadecimal."""

        cls._validar_clave(clave)
        if not isinstance(mensaje, bytes) or len(mensaje) == 0:
            raise ErrorSeguridadMAC("El mensaje a autenticar debe ser de tipo bytes y no estar vacío.")

        autenticador = hmac.HMAC(clave, hashes.SHA256())
        autenticador.update(mensaje)
        etiqueta_bytes = autenticador.finalize()
        etiqueta_hex = etiqueta_bytes.hex()

        _logger.info(
            "Etiqueta MAC generada | Algoritmo: %s | Clave: %d bits | Tamano mensaje: %d B",
            cls.NOMBRE_ALGORITMO,
            cls.TAMANO_CLAVE_BYTES * 8,
            len(mensaje),
        )
        return etiqueta_hex


    @classmethod
    def verificar_mac(cls, clave: bytes, mensaje: bytes, etiqueta_hex: str) -> bool:
        """
        Verifica en tiempo constante una etiqueta HMAC-SHA256 hexadecimal.
        Lanza ErrorSeguridadMAC si la etiqueta o el mensaje fueron manipulados.
        """

        cls._validar_clave(clave)
        if not isinstance(mensaje, bytes) or len(mensaje) == 0:
            raise ErrorSeguridadMAC(
                "El mensaje a verificar debe ser de tipo bytes y no estar vacío."
            )
        if not isinstance(etiqueta_hex, str) or len(etiqueta_hex) != cls.TAMANO_TAG_HEX:
            _logger.warning(
                "Verificación MAC RECHAZADA | Longitud de etiqueta inválida | Algoritmo: %s",
                cls.NOMBRE_ALGORITMO,
            )
            raise ErrorSeguridadMAC(
                "Etiqueta HMAC con formato o longitud inválida."
            )

        try:
            etiqueta_bytes = bytes.fromhex(etiqueta_hex)
        except ValueError as exc:
            _logger.warning("Verificación MAC RECHAZADA | Hexadecimal inválido")
            raise ErrorSeguridadMAC("Etiqueta HMAC no es hexadecimal válido.") from exc

        autenticador = hmac.HMAC(clave, hashes.SHA256())
        autenticador.update(mensaje)
        try:
            autenticador.verify(etiqueta_bytes)
        except InvalidSignature as exc:
            _logger.warning(
                "Verificación MAC RECHAZADA | Etiqueta inválida (posible manipulación) | Algoritmo: %s",
                cls.NOMBRE_ALGORITMO,
            )
            raise ErrorSeguridadMAC(
                "Etiqueta HMAC-SHA256 inválida: los datos han sido modificados o la clave es errónea."
            ) from exc

        _logger.info(
            "Verificación MAC OK | Algoritmo: %s | Clave: %d bits",
            cls.NOMBRE_ALGORITMO,
            cls.TAMANO_CLAVE_BYTES * 8,
        )
        return True


    @classmethod
    def calcular_ancla(cls, clave: bytes, ultimo_seq: int, ultimo_hmac: str) -> Dict[str, Any]:
        """
        Calcula un ancla autenticada del estado final del registro de auditoría
        para detectar borrados o truncamientos de las últimas entradas del log.
        """

        cls._validar_clave(clave)
        if not isinstance(ultimo_seq, int) or ultimo_seq < 0:
            raise ErrorSeguridadMAC("El número de secuencia del ancla es inválido.")
        if not isinstance(ultimo_hmac, str) or len(ultimo_hmac) != cls.TAMANO_TAG_HEX:
            raise ErrorSeguridadMAC("El último HMAC del ancla tiene formato inválido.")

        cuerpo = {
            "algoritmo": cls.NOMBRE_ALGORITMO,
            "ultimo_seq": ultimo_seq,
            "ultimo_hmac": ultimo_hmac,
        }
        etiqueta_ancla = cls.calcular_mac(clave, serializar_json_canonico(cuerpo))
        return {**cuerpo, "ancla_hmac": etiqueta_ancla}


    @classmethod
    def verificar_ancla(cls, clave: bytes, ancla: Dict[str, Any]) -> bool:
        """Verifica la autenticidad del ancla de auditoría."""
        
        cls._validar_clave(clave)
        if not isinstance(ancla, dict):
            raise ErrorSeguridadMAC("El ancla de auditoría está corrupta o vacía.")

        try:
            cuerpo = {
                "algoritmo": ancla["algoritmo"],
                "ultimo_seq": int(ancla["ultimo_seq"]),
                "ultimo_hmac": ancla["ultimo_hmac"],
            }
            etiqueta_ancla = ancla["ancla_hmac"]
        except (KeyError, TypeError, ValueError) as exc:
            raise ErrorSeguridadMAC("Estructura del ancla de auditoría inválida.") from exc

        if cuerpo["algoritmo"] != cls.NOMBRE_ALGORITMO:
            raise ErrorSeguridadMAC("Algoritmo del ancla de auditoría no soportado.")

        return cls.verificar_mac(
            clave=clave,
            mensaje=serializar_json_canonico(cuerpo),
            etiqueta_hex=etiqueta_ancla,
        )
