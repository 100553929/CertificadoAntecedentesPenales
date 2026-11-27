"""
Módulo de cifrado simétrico autenticado (AEAD) mediante AES-256-GCM.

Garantiza simultáneamente confidencialidad, integridad y autenticidad de los
expedientes penales y de los secretos envueltos, vinculando contexto (como el DNI)
mediante Datos Asociados Autenticados (AAD).
"""

import base64
import json
import os
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.exceptions import ErrorSeguridadCifrado
from src.logging_config import obtener_logger

_logger = obtener_logger("aead")


class CifradorAESGCM:
    """
    Implementación de cifrado simétrico autenticado AES-256-GCM (AEAD).
    Genera claves y nonces mediante CSPRNG (os.urandom) y separa explícitamente
    el texto cifrado y el tag de autenticación de 128 bits.
    """

    NOMBRE_ALGORITMO = "AES-256-GCM"
    TAMANO_CLAVE_BYTES = 32  # 256 bits
    TAMANO_NONCE_BYTES = 12  # 96 bits recomendados para GCM
    TAMANO_TAG_BYTES = 16    # 128 bits


    @classmethod
    def _validar_clave(cls, clave: bytes) -> None:
        """Comprueba que la clave sea de tipo bytes y mida exactamente 32 bytes (256 bits)."""

        if not isinstance(clave, bytes) or len(clave) != cls.TAMANO_CLAVE_BYTES:
            raise ErrorSeguridadCifrado(
                f"La clave AES-256-GCM debe ser bytes de exactamente {cls.TAMANO_CLAVE_BYTES} bytes."
            )


    @classmethod
    def generar_clave(cls) -> bytes:
        """
        Genera una clave simétrica aleatoria de 256 bits (32 bytes) utilizando
        una fuente de aleatoriedad criptográficamente segura (CSPRNG).
        """

        clave = AESGCM.generate_key(bit_length=cls.TAMANO_CLAVE_BYTES * 8)
        # Se registran solo metadatos públicos; NUNCA el valor de la clave
        _logger.info(
            "Clave simétrica generada | Algoritmo: %s | Longitud: %d bits | CSPRNG: os.urandom",
            cls.NOMBRE_ALGORITMO,
            cls.TAMANO_CLAVE_BYTES * 8,
        )
        return clave


    @classmethod
    def cifrar(cls, clave: bytes, texto_plano: bytes, datos_asociados: Optional[bytes] = None) -> Dict[str, Any]:
        """
        Cifra `texto_plano` con AES-256-GCM generando un nonce único de 12 bytes
        por operación y autenticando opcionalmente `datos_asociados` (AAD).
        """

        cls._validar_clave(clave)
        if not isinstance(texto_plano, bytes) or len(texto_plano) == 0:
            raise ErrorSeguridadCifrado(
                "El texto plano a cifrar debe ser de tipo bytes y no estar vacío."
            )
        if datos_asociados is not None and not isinstance(datos_asociados, bytes):
            raise ErrorSeguridadCifrado(
                "Los datos asociados (AAD) deben ser None o de tipo bytes."
            )

        # Nonce aleatorio único por operación: en GCM reutilizar (clave, nonce) rompe la seguridad
        nonce = os.urandom(cls.TAMANO_NONCE_BYTES)
        aesgcm = AESGCM(clave)
        # Cifra texto_plano y autentica (texto_cifrado + datos_asociados) en una sola operación.
        # cryptography devuelve ciphertext || tag concatenados (los últimos 16 bytes son el tag).
        resultado = aesgcm.encrypt(nonce, texto_plano, datos_asociados)
        resultado = aesgcm.encrypt(nonce, texto_plano, datos_asociados)

        # Separamos explícitamente texto cifrado y tag para almacenarlos en campos independientes
        ciphertext = resultado[:-cls.TAMANO_TAG_BYTES]
        tag = resultado[-cls.TAMANO_TAG_BYTES:]

        # Traza de auditoría técnica sin exponer texto plano, clave ni el contenido del AAD
        _logger.info(
            "Cifrado AEAD OK | Algoritmo: %s | Clave: %d bits | Nonce: %d B | Tag: %d B | AAD: %s | Tamano: %d B",
            cls.NOMBRE_ALGORITMO,
            cls.TAMANO_CLAVE_BYTES * 8,
            cls.TAMANO_NONCE_BYTES,
            cls.TAMANO_TAG_BYTES,
            "SI" if datos_asociados is not None else "NO",
            len(texto_plano),
        )

        # Empaquetado en Base64 ASCII listo para persistir en JSON.
        # El AAD NO se guarda en el paquete: el descifrador debe reconstruirlo desde contexto fiable.
        return {
            "algoritmo": cls.NOMBRE_ALGORITMO,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "texto_cifrado_b64": base64.b64encode(ciphertext).decode("ascii"),
            "tag_b64": base64.b64encode(tag).decode("ascii"),
            "tiene_aad": datos_asociados is not None,
        }


    @classmethod
    def descifrar(cls, clave: bytes, paquete: Dict[str, Any], datos_asociados_esperados: Optional[bytes] = None) -> bytes:
        """
        Verifica el tag GCM y los datos asociados antes de devolver el texto plano.
        Lanza ErrorSeguridadCifrado ante cualquier alteración o clave errónea.
        """

        # Validación de clave, estructura del paquete y tipo del AAD esperado
        cls._validar_clave(clave)

        if not isinstance(paquete, dict):
            raise ErrorSeguridadCifrado("El paquete cifrado debe ser un diccionario válido.")
        
        if datos_asociados_esperados is not None and not isinstance(datos_asociados_esperados, bytes):
            raise ErrorSeguridadCifrado("Los datos asociados esperados (AAD) deben ser None o bytes.")
        
        # Control anti-downgrade: impide que un atacante sustituya el algoritmo declarado
        if paquete.get("algoritmo") != cls.NOMBRE_ALGORITMO:
            raise ErrorSeguridadCifrado(f"Algoritmo de cifrado no soportado o manipulado: {paquete.get('algoritmo')}.")

        # Decodificación estricta de Base64 (validate=True rechaza caracteres corruptos o inyectados)
        try:
            nonce = base64.b64decode(paquete["nonce_b64"], validate=True)
            ciphertext = base64.b64decode(paquete["texto_cifrado_b64"], validate=True)
            tag = base64.b64decode(paquete["tag_b64"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            _logger.warning("Descifrado AEAD RECHAZADO | Paquete JSON/Base64 corrupto")
            raise ErrorSeguridadCifrado(
                "El paquete cifrado está incompleto o contiene Base64 inválido."
            ) from exc

        # Comprobación exacta de longitudes para evitar tags truncados o nonces malformados
        if len(nonce) != cls.TAMANO_NONCE_BYTES:
            raise ErrorSeguridadCifrado(
                f"Longitud de nonce inválida ({len(nonce)} B; esperados {cls.TAMANO_NONCE_BYTES} B)."
            )
        if len(tag) != cls.TAMANO_TAG_BYTES:
            raise ErrorSeguridadCifrado(
                f"Longitud de tag inválida ({len(tag)} B; esperados {cls.TAMANO_TAG_BYTES} B)."
            )
        if len(ciphertext) == 0:
            raise ErrorSeguridadCifrado("El texto cifrado está vacío.")

        # Verificación del tag GCM + descifrado (fail-closed):
        # Se recomponen ciphertext + tag; si cambia 1 solo bit del ciphertext, tag, nonce, AAD o clave,
        # cryptography lanza InvalidTag y nunca libera ningún byte en claro.
        aesgcm = AESGCM(clave)
        try:
            texto_plano = aesgcm.decrypt(
                nonce, ciphertext + tag, datos_asociados_esperados
            )
        except InvalidTag as exc:
            _logger.warning(
                "Descifrado AEAD RECHAZADO | Fallo de integridad/autenticidad (InvalidTag) | Algoritmo: %s",
                cls.NOMBRE_ALGORITMO,
            )
            raise ErrorSeguridadCifrado(
                "Error de verificación AEAD: tag de autenticación inválido, clave incorrecta o AAD manipulado."
            ) from exc

        _logger.info(
            "Descifrado AEAD OK | Algoritmo: %s | Integridad verificada (%d B)",
            cls.NOMBRE_ALGORITMO,
            len(texto_plano),
        )
        return texto_plano


    @classmethod
    def cifrar_json(cls, clave: bytes, datos: Any, datos_asociados: Optional[bytes] = None) -> Dict[str, Any]:
        """Serializa un objeto JSON en UTF-8 y lo cifra con AES-256-GCM."""
        # Aquí no hace falta serialización canónica porque AES-GCM devuelve exactamente
        # los mismos bytes cifrados al descifrar (no se recalcula ningún hash sobre el dict).
        try:
            payload = json.dumps(datos, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ErrorSeguridadCifrado(f"No se pudo serializar JSON para cifrar: {exc}") from exc
        return cls.cifrar(clave=clave, texto_plano=payload, datos_asociados=datos_asociados)


    @classmethod
    def descifrar_json(cls, clave: bytes, paquete: Dict[str, Any], datos_asociados_esperados: Optional[bytes] = None) -> Any:
        """Descifra un paquete AES-256-GCM autenticado y deserializa el JSON resultante."""
        
        texto_plano = cls.descifrar(
            clave=clave,
            paquete=paquete,
            datos_asociados_esperados=datos_asociados_esperados,
        )
        try:
            return json.loads(texto_plano.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ErrorSeguridadCifrado(
                "El contenido descifrado no es un JSON UTF-8 válido."
            ) from exc
