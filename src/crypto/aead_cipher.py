"""
Módulo de cifrado simétrico autenticado (AEAD) mediante AES-256-GCM.
Garantiza la confidencialidad, integridad y autenticidad de los expedientes penales.
"""

import os
import re
import base64
from typing import Dict, Any, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


class ErrorSeguridadCifrado(Exception):
    """
    Excepción personalizada que se lanza cuando falla la verificación del tag
    de autenticación GCM o los parámetros criptográficos son inválidos.
    """


class CifradorAESGCM:
    """
    Implementación de cifrado simétrico autenticado AES-256-GCM (AEAD).
    Separa la lógica criptográfica del resto de la aplicación y gestiona
    de forma segura la generación de claves y nonces.
    """
    NOMBRE_ALGORITMO = "AES-256-GCM"
    TAMANO_CLAVE_BYTES = 32   # 256 bits (longitud segura para AES-256)
    TAMANO_NONCE_BYTES = 12   # 96 bits (tamaño estándar recomendado para modo GCM)
    TAMANO_TAG_BYTES = 16     # 128 bits (tamaño de la etiqueta de integridad GCM)

    @classmethod
    def generar_clave(cls) -> bytes:
        """
        Genera una clave simétrica aleatoria de 256 bits (32 bytes) utilizando
        una fuente de aleatoriedad criptográficamente segura (CSPRNG).
        """
        # Genera una clave de 256 bits con entropía del sistema operativo, se usa CSPRNG con os.urandom()
        clave = AESGCM.generate_key(bit_length=cls.TAMANO_CLAVE_BYTES * 8)

        # Log de depuración seguro: muestra metadatos pero NUNCA la clave secreta
        print(
            f"[CRYPTO-LOG] Clave simétrica generada | "
            f"Algoritmo: {cls.NOMBRE_ALGORITMO} | "
            f"Longitud: {cls.TAMANO_CLAVE_BYTES * 8} bits | CSPRNG: os.urandom"
        )
        return clave

    @classmethod
    def cifrar(cls, clave: bytes, texto_plano: bytes, datos_asociados: Optional[bytes] = None) -> Dict[str, Any]:
        """
        Cifra un mensaje en claro (bytes) usando AES-256-GCM.

        Parámetros:
            clave: Clave secreta de 32 bytes (256 bits).
            texto_plano: Datos en claro que se desean proteger (en bytes).
            datos_asociados: Metadatos opcionales (AAD) como el DNI o ID de registro
                             que no se cifran pero sí se autentican contra manipulaciones.

        Devuelve:
            Diccionario con el nonce, texto cifrado y tag codificados en Base64.
        """
        # 1. Validamos que la clave tenga la longitud correcta (32 bytes) y el tipo de los datos asociados
        cls._validar_clave(clave)
        cls._validar_aad(datos_asociados)

        # 2. Validamos que el texto en claro sea de tipo bytes y no esté vacío
        if not isinstance(texto_plano, bytes) or len(texto_plano) == 0:
            raise ValueError("El texto en claro debe ser de tipo bytes y no puede estar vacío.")

        # 3. Generamos un nonce aleatorio de 12 bytes único para esta operación.
        #    NUNCA se debe usar un nonce constante ni reutilizarlo con la misma clave.
        nonce = os.urandom(cls.TAMANO_NONCE_BYTES)

        # 4. Instanciamos el cifrador AES-GCM con nuestra clave de 256 bits
        cifrador = AESGCM(clave)

        # 5. Ejecutamos el cifrado autenticado.
        #    La librería cryptography devuelve: texto_cifrado + tag (los últimos 16 bytes).
        cifrado_con_tag = cifrador.encrypt(nonce, texto_plano, datos_asociados)

        # 6. Separamos explícitamente el texto cifrado (indice 0 hasta -16) y el tag de autenticación (los 16 últimos bytes)
        #    para almacenarlos por separado en el JSON y facilitar las pruebas negativas.
        texto_cifrado = cifrado_con_tag[:-cls.TAMANO_TAG_BYTES]
        tag = cifrado_con_tag[-cls.TAMANO_TAG_BYTES:]

        # Para el JSON: guardamos los bytes exactos del AAD en Base64 sin pérdida de datos
        aad_b64 = (
            base64.b64encode(datos_asociados).decode("ascii")
            if datos_asociados else None
        )

        # Para el log y vista previa: texto decodificado con DNI/NIE enmascarado
        info_aad_log = cls._formatear_aad_log(datos_asociados)

        print(
            f"[CRYPTO-LOG] Cifrado AEAD completado | "
            f"Algoritmo: {cls.NOMBRE_ALGORITMO} | Clave: {len(clave) * 8} bits | "
            f"Nonce (hex): {nonce.hex()} | Tag GCM (hex): {tag.hex()} | "
            f"AAD vinculado: '{info_aad_log}'"
        )

        # 7. Devolvemos el paquete listo para guardarse en un fichero JSON
        return {
            "algoritmo": cls.NOMBRE_ALGORITMO,
            "longitud_clave_bits": cls.TAMANO_CLAVE_BYTES * 8,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "aad_b64": aad_b64,
            "aad_legible": info_aad_log if datos_asociados else None,
            "texto_cifrado_b64": base64.b64encode(texto_cifrado).decode("ascii"),
            "tag_b64": base64.b64encode(tag).decode("ascii"),
        }

    @classmethod
    def descifrar(cls, clave: bytes, paquete_cifrado: Dict[str, Any], datos_asociados_esperados: Optional[bytes] = None) -> bytes:
        """
        Verifica la etiqueta de integridad (tag GCM) y descifra el paquete.
        Si el texto cifrado, el nonce, el AAD o el tag han sido modificados,
        o si la clave es incorrecta, rechaza los datos lanzando ErrorSeguridadCifrado.
        """
        # 1. Validamos el formato y longitud de la clave y de los datos asociados esperados
        cls._validar_clave(clave)
        cls._validar_aad(datos_asociados_esperados)

        # 2. Extraemos y decodificamos los componentes desde Base64
        try:
            nonce = base64.b64decode(paquete_cifrado["nonce_b64"], validate = True)
            texto_cifrado = base64.b64decode(paquete_cifrado["texto_cifrado_b64"], validate = True)
            tag = base64.b64decode(paquete_cifrado["tag_b64"], validate = True)
        except (KeyError, ValueError, TypeError) as exc:
            raise ErrorSeguridadCifrado(
                f"El formato del paquete cifrado es inválido o faltan campos: {exc}"
            ) from exc

        # 3. Comprobamos que las longitudes del nonce (12 bytes) y del tag (16 bytes) sean exactas
        if len(nonce) != cls.TAMANO_NONCE_BYTES or len(tag) != cls.TAMANO_TAG_BYTES:
            raise ErrorSeguridadCifrado(
                "Longitud de nonce o de etiqueta de autenticación (tag) incorrecta."
            )

        cifrador = AESGCM(clave)

        # 4. Concatenamos de nuevo texto_cifrado + tag como requiere AESGCM.decrypt()
        cifrado_con_tag = texto_cifrado + tag

        # 5. Intentamos verificar la autenticidad y descifrar
        try:
            texto_plano = cifrador.decrypt(nonce, cifrado_con_tag, datos_asociados_esperados)
            print(
                f"[CRYPTO-LOG] Descifrado y verificación AEAD EXITOSOS | "
                f"Algoritmo: {cls.NOMBRE_ALGORITMO} | Clave: {len(clave) * 8} bits | "
                f"Tag verificado (hex): {tag.hex()}"
            )
            return texto_plano
        except InvalidTag as exc:
            # Si falla la verificación del tag, se bloquea la operación inmediatamente
            print(
                f"[CRYPTO-ALERT] ¡FALLO DE VERIFICACIÓN AEAD! | "
                f"Algoritmo: {cls.NOMBRE_ALGORITMO} | "
                f"Motivo: El texto cifrado, el AAD o el tag GCM han sido alterados, "
                f"o la clave proporcionada es incorrecta. Operación abortada."
            )
            raise ErrorSeguridadCifrado(
                "Rechazo de seguridad: integridad comprometida o clave inválida (InvalidTag)."
            ) from exc

    @classmethod
    def _validar_clave(cls, clave: bytes) -> None:
        """
        Método interno para validar que la clave sea de tipo bytes y mida 32 bytes (256 bits).
        """
        if not isinstance(clave, bytes) or len(clave) != cls.TAMANO_CLAVE_BYTES:
            raise ValueError(
                f"La clave para {cls.NOMBRE_ALGORITMO} debe ser de tipo bytes y tener "
                f"exactamente {cls.TAMANO_CLAVE_BYTES} bytes ({cls.TAMANO_CLAVE_BYTES * 8} bits)."
            )

    @classmethod
    def _validar_aad(cls, datos_asociados: Optional[bytes]) -> None:
        """
        Valida que los datos asociados (AAD), si se proporcionan, sean de tipo bytes.
        """
        if datos_asociados is not None and not isinstance(datos_asociados, bytes):
            raise TypeError(
                "Los datos asociados (AAD) deben ser de tipo bytes o None."
            )

    @classmethod
    def _formatear_aad_log(cls, datos_asociados: Optional[bytes]) -> str:
        """
        Convierte el AAD a texto legible para logs, sanitizando saltos de línea
        y enmascarando identificadores personales (DNI/NIE).
        """
        if not datos_asociados:
            return "Ninguno"

        # Decodificamos sustituyendo bytes no UTF-8 por el carácter de reemplazo U+FFFD
        texto = datos_asociados.decode("utf-8", errors="replace")

        # Eliminamos saltos de línea para evitar ataques de inyección en logs
        texto = texto.replace("\r", "").replace("\n", "")

        # Enmascaramos DNI (8 dígitos + letra) y NIE (X/Y/Z + 7 dígitos + letra)
        # Ejemplo: 'REC-0001|87654321Z' -> 'REC-0001|****4321Z'
        texto_enmascarado = re.sub(
            r"\b([XYZxyz]?\d{4})(\d{4}[A-Za-z])\b",
            r"****\2",
            texto,
        )
        return texto_enmascarado

# =====================================================================
# Ejemplo rápido de ejecución (Prueba Positiva y Prueba Negativa)
# =====================================================================
if __name__ == "__main__":
    import json

    print("--- 1. PRUEBA POSITIVA: Cifrado y descifrado legítimo ---")
    clave_secreta = CifradorAESGCM.generar_clave()

    expediente_penal = {
        "dni": "87654321Z",
        "estado": "CON_ANTECEDENTES",
        "delito": "Delito contra la seguridad vial"
    }
    datos_en_claro = json.dumps(expediente_penal).encode("utf-8")
    aad_contexto = b"REC-0001|87654321Z"

    # Ciframos el expediente
    paquete = CifradorAESGCM.cifrar(clave_secreta, datos_en_claro, datos_asociados=aad_contexto)

    # Desciframos el expediente
    datos_recuperados = CifradorAESGCM.descifrar(clave_secreta, paquete, datos_asociados_esperados=aad_contexto)
    print("Expediente recuperado:", json.loads(datos_recuperados.decode("utf-8")))

    print("\n--- 2. PRUEBA NEGATIVA: Manipulación de 1 byte del texto cifrado ---")
    paquete_manipulado = paquete.copy()
    bytes_cifrados = bytearray(base64.b64decode(paquete_manipulado["texto_cifrado_b64"]))
    bytes_cifrados[0] ^= 0xFF  # Invertimos los bits del primer byte para simular un ataque
    paquete_manipulado["texto_cifrado_b64"] = base64.b64encode(bytes(bytes_cifrados)).decode("utf-8")

    try:
        CifradorAESGCM.descifrar(clave_secreta, paquete_manipulado, datos_asociados_esperados=aad_contexto)
    except ErrorSeguridadCifrado as error:
        print("Ataque detectado y bloqueado con éxito:", error)

    print("\n--- 3. PRUEBA DE VALIDACIÓN: AAD con tipo incorrecto (str) ---")
    try:
        CifradorAESGCM.cifrar(
                clave_secreta, datos_en_claro, datos_asociados="REC-0001|87654321Z"  # type: ignore[arg-type]
            )
    except TypeError as error:
        print("Validación de tipo correcta:", error)