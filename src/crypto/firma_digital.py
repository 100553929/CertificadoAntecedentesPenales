"""
Módulo de firma digital mediante ECDSA sobre la curva segura NIST P-256 (SECP256R1)
bajo el paradigma 'Resume y firma' con SHA-256.

Implementa:
- Generación de pares de claves ECDSA P-256 (256 bits, equivalente a RSA-3072).
- Protección en reposo de claves privadas en formato PKCS#8 cifrado con contraseña.
- Firma digital aleatoria con apéndice, exponiendo componentes públicos (r, s).
- Verificación fail-closed que rechaza explícitamente cualquier firma o dato manipulado.
"""

import base64
import hashlib
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from src.exceptions import ErrorSeguridadFirma
from src.logging_config import obtener_logger

_logger = obtener_logger("ecdsa")


class FirmaDigitalECDSA:
    """
    Esquema de firma digital ECDSA-SHA256 (Aleatorio y Con Apéndice).
    Garantiza autenticidad del emisor, integridad del certificado y no repudio.
    """

    NOMBRE_ALGORITMO = "ECDSA-SHA256"
    NOMBRE_CURVA = "SECP256R1 (NIST P-256)"
    LONGITUD_CLAVE_BITS = 256

    @classmethod
    def generar_par_claves(
        cls,
    ) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
        """Genera un par de claves asimétricas ECDSA sobre la curva SECP256R1."""
        clave_privada = ec.generate_private_key(ec.SECP256R1())
        clave_publica = clave_privada.public_key()
        _logger.info(
            "Par de claves asimétricas generado | Algoritmo: %s | Curva: %s | Longitud: %d bits",
            cls.NOMBRE_ALGORITMO,
            cls.NOMBRE_CURVA,
            cls.LONGITUD_CLAVE_BITS,
        )
        return clave_privada, clave_publica

    @classmethod
    def guardar_clave_privada_protegida(
        cls,
        clave_privada: ec.EllipticCurvePrivateKey,
        contrasena: str,
    ) -> bytes:
        """
        Serializa una clave privada ECDSA en formato PEM PKCS#8 cifrado con
        BestAvailableEncryption a partir de la contraseña del propietario.
        """
        if not isinstance(clave_privada, ec.EllipticCurvePrivateKey):
            raise ErrorSeguridadFirma("La clave privada proporcionada no es de curva elíptica.")
        if not isinstance(contrasena, str) or not contrasena:
            raise ErrorSeguridadFirma(
                "Se requiere una contraseña no vacía para proteger la clave privada PKCS#8."
            )

        pem_cifrado = clave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                contrasena.encode("utf-8")
            ),
        )
        _logger.info(
            "Clave privada protegida | Formato: PKCS#8 PEM cifrado | Algoritmo: %s",
            cls.NOMBRE_ALGORITMO,
        )
        return pem_cifrado

    @classmethod
    def cargar_clave_privada_protegida(
        cls,
        pem_bytes: bytes,
        contrasena: str,
    ) -> ec.EllipticCurvePrivateKey:
        """
        Desbloquea una clave privada PKCS#8 cifrada usando su contraseña.
        Rechaza con ErrorSeguridadFirma si la contraseña o el PEM son inválidos.
        """
        if not isinstance(pem_bytes, bytes) or not pem_bytes:
            raise ErrorSeguridadFirma("El contenido PEM de la clave privada está vacío.")
        if not isinstance(contrasena, str) or not contrasena:
            raise ErrorSeguridadFirma("Debe proporcionar la contraseña de la clave privada.")

        try:
            clave = serialization.load_pem_private_key(
                pem_bytes, password=contrasena.encode("utf-8")
            )
        except (ValueError, TypeError) as exc:
            _logger.warning(
                "Desbloqueo de clave privada PKCS#8 RECHAZADO | Contraseña errónea o PEM corrupto"
            )
            raise ErrorSeguridadFirma(
                "No se pudo desbloquear la clave privada PKCS#8: contraseña incorrecta o fichero corrupto."
            ) from exc

        if not isinstance(clave, ec.EllipticCurvePrivateKey) or not isinstance(
            clave.curve, ec.SECP256R1
        ):
            raise ErrorSeguridadFirma(
                "La clave privada cargada no corresponde a ECDSA SECP256R1."
            )

        _logger.info("Clave privada PKCS#8 desbloqueada en RAM correctamente")
        return clave

    @classmethod
    def exportar_clave_publica_pem(
        cls, clave_publica: ec.EllipticCurvePublicKey
    ) -> bytes:
        """Exporta una clave pública ECDSA en formato PEM SubjectPublicKeyInfo."""
        if not isinstance(clave_publica, ec.EllipticCurvePublicKey):
            raise ErrorSeguridadFirma("La clave pública no es de curva elíptica.")
        return clave_publica.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @classmethod
    def cargar_clave_publica_pem(
        cls, pem_bytes: bytes
    ) -> ec.EllipticCurvePublicKey:
        """Carga y valida una clave pública ECDSA SECP256R1 desde PEM."""
        if not isinstance(pem_bytes, bytes) or not pem_bytes:
            raise ErrorSeguridadFirma("El PEM de la clave pública está vacío.")
        try:
            clave = serialization.load_pem_public_key(pem_bytes)
        except (ValueError, TypeError) as exc:
            raise ErrorSeguridadFirma("Clave pública PEM inválida o corrupta.") from exc

        if not isinstance(clave, ec.EllipticCurvePublicKey) or not isinstance(
            clave.curve, ec.SECP256R1
        ):
            raise ErrorSeguridadFirma(
                "La clave pública no corresponde a la curva segura SECP256R1."
            )
        return clave

    @classmethod
    def firmar(
        cls,
        clave_privada: ec.EllipticCurvePrivateKey,
        datos: bytes,
    ) -> Dict[str, Any]:
        """
        Firma digitalmente `datos` mediante ECDSA-SHA256 (esquema aleatorio y con apéndice).
        Devuelve el paquete de firma con los parámetros públicos y componentes (r, s).
        """
        if not isinstance(clave_privada, ec.EllipticCurvePrivateKey):
            raise ErrorSeguridadFirma("Clave privada inválida para firmar.")
        if not isinstance(datos, bytes) or len(datos) == 0:
            raise ErrorSeguridadFirma(
                "Los datos a firmar deben ser de tipo bytes y no estar vacíos."
            )

        resumen_sha256 = hashlib.sha256(datos).hexdigest()
        firma_der = clave_privada.sign(datos, ec.ECDSA(hashes.SHA256()))
        r_val, s_val = decode_dss_signature(firma_der)
        firma_b64 = base64.b64encode(firma_der).decode("ascii")

        _logger.info(
            "Firma digital generada | Algoritmo: %s | Curva: %s | Clave: %d bits | SHA-256: %s... | r: %s... | s: %s...",
            cls.NOMBRE_ALGORITMO,
            cls.NOMBRE_CURVA,
            cls.LONGITUD_CLAVE_BITS,
            resumen_sha256[:16],
            format(r_val, "x")[:12],
            format(s_val, "x")[:12],
        )

        return {
            "algoritmo": cls.NOMBRE_ALGORITMO,
            "curva": cls.NOMBRE_CURVA,
            "longitud_clave_bits": cls.LONGITUD_CLAVE_BITS,
            "hash_sha256_datos": resumen_sha256,
            "firma_b64": firma_b64,
            "componentes_rs": {
                "r_hex": format(r_val, "064x"),
                "s_hex": format(s_val, "064x"),
            },
        }

    @classmethod
    def verificar(
        cls,
        clave_publica: ec.EllipticCurvePublicKey,
        datos: bytes,
        firma_b64: str,
    ) -> bool:
        """
        Verifica una firma digital ECDSA-SHA256 con apéndice.
        Rechaza explícitamente lanzando ErrorSeguridadFirma si es inválida o manipulada.
        """
        if not isinstance(clave_publica, ec.EllipticCurvePublicKey):
            raise ErrorSeguridadFirma("Clave pública inválida para verificar.")
        if not isinstance(datos, bytes) or len(datos) == 0:
            raise ErrorSeguridadFirma("Los datos a verificar no pueden estar vacíos.")
        if not isinstance(firma_b64, str) or not firma_b64:
            raise ErrorSeguridadFirma("La firma digital está vacía.")

        try:
            firma_der = base64.b64decode(firma_b64, validate=True)
        except (ValueError, TypeError) as exc:
            _logger.warning("Verificación firma digital RECHAZADA | Base64 inválido")
            raise ErrorSeguridadFirma("La firma no tiene formato Base64 válido.") from exc

        try:
            clave_publica.verify(firma_der, datos, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            _logger.warning(
                "Verificación firma digital RECHAZADA (⊥) | Algoritmo: %s | Curva: %s",
                cls.NOMBRE_ALGORITMO,
                cls.NOMBRE_CURVA,
            )
            raise ErrorSeguridadFirma(
                "Firma digital inválida: el documento ha sido alterado o la firma no corresponde al emisor."
            ) from exc

        _logger.info(
            "Verificación firma digital OK | Algoritmo: %s | Curva: %s | Clave: %d bits",
            cls.NOMBRE_ALGORITMO,
            cls.NOMBRE_CURVA,
            cls.LONGITUD_CLAVE_BITS,
        )
        return True
