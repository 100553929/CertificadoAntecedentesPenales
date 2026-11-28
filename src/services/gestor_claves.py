"""
Gestor central de claves y jerarquía criptográfica (Envelope Encryption + HKDF + PKI).

Garantiza que ninguna clave simétrica ni clave privada sin cifrar se almacene
jamás en texto plano en disco:
- K_master (256 bits) existe únicamente en RAM y se persiste envuelta (Key Wrapping)
  con AES-256-GCM usando una KEK derivada de la contraseña de cada funcionario
  mediante PBKDF2-HMAC-SHA256 (600.000 iteraciones).
- A partir de K_master se derivan en RAM con HKDF-SHA256 las subclaves separadas
  K_db (expedientes), K_hmac (auditoría) y K_totp (2FA de funcionarios).
- Las claves privadas ECDSA (CA y funcionarios) se guardan cifradas en PKCS#8 PEM.
"""

import base64
import os
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from src.crypto.autenticacion_kdf import GestorAutenticacionKDF
from src.crypto.cifrado_aead import CifradorAESGCM
from src.crypto.firma_digital import FirmaDigitalECDSA
from src.crypto.pki_x509 import AutoridadCertificadoraPKI
from src.exceptions import (
    ErrorAutenticacion,
    ErrorGestionClaves,
    ErrorSeguridadCifrado,
    ErrorSeguridadFirma,
    ErrorSeguridadPKI,
)
from src.logging_config import obtener_logger
from src.storage.repositorio import RepositorioArchivos

_logger = obtener_logger("keystore")


@dataclass
class ContextoClavesFuncionario:
    """Claves desbloqueadas en memoria RAM durante la sesión de un funcionario."""

    k_master: Optional[bytes]
    k_db: Optional[bytes]
    k_hmac: Optional[bytes]
    k_totp: Optional[bytes]
    clave_privada_ecdsa: Optional[ec.EllipticCurvePrivateKey]
    certificado_x509_pem: Optional[bytes]

    def limpiar(self) -> None:
        """Elimina las referencias a secretos de sesión al cerrar sesión."""
        self.k_master = None
        self.k_db = None
        self.k_hmac = None
        self.k_totp = None
        self.clave_privada_ecdsa = None
        self.certificado_x509_pem = None


class GestorClaves:
    """Orquesta la inicialización, envoltura y desbloqueo de claves del sistema."""

    INFO_K_DB = b"registro-penados:v1:aes-256-gcm:expedientes"
    INFO_K_HMAC = b"registro-penados:v1:hmac-sha256:auditoria"
    INFO_K_TOTP = b"registro-penados:v1:aes-256-gcm:totp"

    def __init__(self, repo: RepositorioArchivos) -> None:
        self.repo = repo

    def sistema_inicializado(self) -> bool:
        """Comprueba si la infraestructura PKI y el keystore ya existen."""
        return (
            self.repo.keystore_path.exists()
            and self.repo.ca_cert_path.exists()
            and self.repo.ca_key_path.exists()
        )

    @staticmethod
    def _aad_envoltura_master(dni: str) -> bytes:
        return f"KEY_WRAP|v1|{dni}|k_master".encode("utf-8")

    @classmethod
    def _derivar_subclaves(
        cls, k_master: bytes, hkdf_salt: bytes
    ) -> tuple[bytes, bytes, bytes]:
        k_db = GestorAutenticacionKDF.derivar_subclave_hkdf(
            clave_maestra=k_master, salt=hkdf_salt, info=cls.INFO_K_DB
        )
        k_hmac = GestorAutenticacionKDF.derivar_subclave_hkdf(
            clave_maestra=k_master, salt=hkdf_salt, info=cls.INFO_K_HMAC
        )
        k_totp = GestorAutenticacionKDF.derivar_subclave_hkdf(
            clave_maestra=k_master, salt=hkdf_salt, info=cls.INFO_K_TOTP
        )
        return k_db, k_hmac, k_totp

    @classmethod
    def _envolver_k_master(
        cls, dni: str, password: str, k_master: bytes
    ) -> dict:
        kek_salt = GestorAutenticacionKDF.generar_salt()
        kek = GestorAutenticacionKDF.derivar_clave(
            contrasena=password,
            salt=kek_salt,
            iteraciones=GestorAutenticacionKDF.ITERACIONES_DEFECTO,
            longitud=32,
        )
        paquete_wrap = CifradorAESGCM.cifrar(
            clave=kek,
            texto_plano=k_master,
            datos_asociados=cls._aad_envoltura_master(dni),
        )
        return {
            "algoritmo_kek": GestorAutenticacionKDF.ALGORITMO_KDF,
            "iteraciones": GestorAutenticacionKDF.ITERACIONES_DEFECTO,
            "kek_salt_b64": base64.b64encode(kek_salt).decode("ascii"),
            "paquete_k_master": paquete_wrap,
        }

    def inicializar_infraestructura(
        self,
        admin_dni: str,
        admin_nombre: str,
        admin_password: str,
        ca_password: Optional[str] = None,
    ) -> ContextoClavesFuncionario:
        """
        Inicializa la CA raíz X.509, genera K_master en RAM, aprovisiona al primer
        funcionario administrador y persiste el almacén cifrado sin claves en claro.
        """
        if self.sistema_inicializado():
            raise ErrorGestionClaves(
                "La infraestructura criptográfica ya está inicializada."
            )

        self.repo.asegurar_directorios()
        pass_ca = ca_password if ca_password else admin_password

        # 1. Generar clave maestra de 256 bits y salt HKDF
        k_master = os.urandom(32)
        hkdf_salt = GestorAutenticacionKDF.generar_salt()

        # 2. Generar CA Raíz del Ministerio de Justicia
        clave_priv_ca, _ = FirmaDigitalECDSA.generar_par_claves()
        cert_ca = AutoridadCertificadoraPKI.crear_certificado_ca_raiz(clave_priv_ca)
        ca_key_pem = FirmaDigitalECDSA.guardar_clave_privada_protegida(
            clave_priv_ca, pass_ca
        )
        ca_cert_pem = AutoridadCertificadoraPKI.exportar_certificado_pem(cert_ca)

        self.repo.guardar_bytes_atomico(
            self.repo.ca_key_path, ca_key_pem, restrictivo=True
        )
        self.repo.guardar_bytes_atomico(
            self.repo.ca_cert_path, ca_cert_pem, restrictivo=False
        )

        # 3. Generar par ECDSA y certificado X.509 del funcionario administrador
        clave_priv_admin, clave_pub_admin = FirmaDigitalECDSA.generar_par_claves()
        cert_admin = AutoridadCertificadoraPKI.emitir_certificado_funcionario(
            clave_publica_func=clave_pub_admin,
            dni_func=admin_dni,
            nombre_func=admin_nombre,
            cert_ca=cert_ca,
            clave_privada_ca=clave_priv_ca,
        )
        admin_key_pem = FirmaDigitalECDSA.guardar_clave_privada_protegida(
            clave_priv_admin, admin_password
        )
        admin_cert_pem = AutoridadCertificadoraPKI.exportar_certificado_pem(cert_admin)

        self.repo.guardar_bytes_atomico(
            self.repo.ruta_clave_funcionario(admin_dni), admin_key_pem, restrictivo=True
        )
        self.repo.guardar_bytes_atomico(
            self.repo.ruta_certificado_funcionario(admin_dni),
            admin_cert_pem,
            restrictivo=False,
        )

        # 4. Envolver K_master con la KEK personal del administrador y guardar keystore
        sobre_admin = self._envolver_k_master(admin_dni, admin_password, k_master)
        keystore = {
            "version": "1.0",
            "algoritmo_hkdf": GestorAutenticacionKDF.ALGORITMO_HKDF,
            "hkdf_salt_b64": base64.b64encode(hkdf_salt).decode("ascii"),
            "wrapped_master_keys": {admin_dni: sobre_admin},
        }
        self.repo.guardar_json_atomico(
            self.repo.keystore_path, keystore, restrictivo=True
        )

        k_db, k_hmac, k_totp = self._derivar_subclaves(k_master, hkdf_salt)
        _logger.info(
            "Infraestructura de claves inicializada | CA Raíz X.509 + Envelope Encryption AES-256-GCM"
        )
        return ContextoClavesFuncionario(
            k_master=k_master,
            k_db=k_db,
            k_hmac=k_hmac,
            k_totp=k_totp,
            clave_privada_ecdsa=clave_priv_admin,
            certificado_x509_pem=admin_cert_pem,
        )

    def desbloquear_claves_funcionario(
        self, dni: str, password: str
    ) -> ContextoClavesFuncionario:
        """
        Deriva la KEK personal en RAM, desenvuelve K_master, deriva subclaves HKDF
        y desbloquea la clave privada PKCS#8 y certificado X.509 del funcionario.
        """
        if not self.sistema_inicializado():
            raise ErrorGestionClaves("El sistema no ha sido inicializado todavía.")

        keystore = self.repo.leer_json(self.repo.keystore_path)
        if not isinstance(keystore, dict):
            raise ErrorGestionClaves("El almacén de claves (keystore.json) es inválido.")

        sobres = keystore.get("wrapped_master_keys", {})
        if dni not in sobres:
            raise ErrorGestionClaves(
                f"El funcionario '{dni}' no posee clave maestra envuelta en el keystore."
            )

        sobre = sobres[dni]
        try:
            kek_salt = base64.b64decode(sobre["kek_salt_b64"], validate=True)
            iteraciones = int(sobre["iteraciones"])
            paquete_wrap = sobre["paquete_k_master"]
            hkdf_salt = base64.b64decode(keystore["hkdf_salt_b64"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise ErrorGestionClaves(
                "El sobre criptográfico del funcionario está corrupto."
            ) from exc

        kek = GestorAutenticacionKDF.derivar_clave(
            contrasena=password,
            salt=kek_salt,
            iteraciones=iteraciones,
            longitud=32,
        )

        try:
            k_master = CifradorAESGCM.descifrar(
                clave=kek,
                paquete=paquete_wrap,
                datos_asociados_esperados=self._aad_envoltura_master(dni),
            )
        except ErrorSeguridadCifrado as exc:
            raise ErrorAutenticacion(
                "No se pudo desbloquear el sobre criptográfico del funcionario."
            ) from exc

        ruta_key = self.repo.ruta_clave_funcionario(dni)
        ruta_cert = self.repo.ruta_certificado_funcionario(dni)
        key_pem = self.repo.leer_bytes(ruta_key)
        cert_pem = self.repo.leer_bytes(ruta_cert)

        clave_priv_func = FirmaDigitalECDSA.cargar_clave_privada_protegida(
            key_pem, password
        )
        cert_func = AutoridadCertificadoraPKI.cargar_certificado_pem(cert_pem)
        cert_ca = self.cargar_certificado_ca()
        AutoridadCertificadoraPKI.verificar_certificado_funcionario(
            cert_func=cert_func,
            cert_ca=cert_ca,
            dni_esperado=dni,
        )

        k_db, k_hmac, k_totp = self._derivar_subclaves(k_master, hkdf_salt)
        _logger.info("Claves de sesión del funcionario desbloqueadas en RAM correctamente")
        return ContextoClavesFuncionario(
            k_master=k_master,
            k_db=k_db,
            k_hmac=k_hmac,
            k_totp=k_totp,
            clave_privada_ecdsa=clave_priv_func,
            certificado_x509_pem=cert_pem,
        )

    def aprovisionar_nuevo_funcionario(
        self,
        dni_nuevo: str,
        nombre_nuevo: str,
        password_nuevo: str,
        k_master_activo: bytes,
        ca_password: str,
    ) -> None:
        """
        Emite un par de claves ECDSA y certificado X.509 para un nuevo funcionario
        y envuelve K_master con la KEK derivada de su contraseña.
        """
        if not self.sistema_inicializado():
            raise ErrorGestionClaves("El sistema no está inicializado.")
        if not isinstance(k_master_activo, bytes) or len(k_master_activo) != 32:
            raise ErrorGestionClaves("Se requiere una clave maestra activa válida en RAM.")

        ca_key_pem = self.repo.leer_bytes(self.repo.ca_key_path)
        try:
            clave_priv_ca = FirmaDigitalECDSA.cargar_clave_privada_protegida(
                ca_key_pem, ca_password
            )
        except ErrorSeguridadFirma as exc:
            raise ErrorAutenticacion(
                "Contraseña de la Autoridad Certificadora (CA) incorrecta."
            ) from exc

        cert_ca = self.cargar_certificado_ca()
        clave_priv_func, clave_pub_func = FirmaDigitalECDSA.generar_par_claves()
        cert_func = AutoridadCertificadoraPKI.emitir_certificado_funcionario(
            clave_publica_func=clave_pub_func,
            dni_func=dni_nuevo,
            nombre_func=nombre_nuevo,
            cert_ca=cert_ca,
            clave_privada_ca=clave_priv_ca,
        )

        func_key_pem = FirmaDigitalECDSA.guardar_clave_privada_protegida(
            clave_priv_func, password_nuevo
        )
        func_cert_pem = AutoridadCertificadoraPKI.exportar_certificado_pem(cert_func)

        self.repo.guardar_bytes_atomico(
            self.repo.ruta_clave_funcionario(dni_nuevo), func_key_pem, restrictivo=True
        )
        self.repo.guardar_bytes_atomico(
            self.repo.ruta_certificado_funcionario(dni_nuevo),
            func_cert_pem,
            restrictivo=False,
        )

        keystore = self.repo.leer_json(self.repo.keystore_path)
        sobres = keystore.setdefault("wrapped_master_keys", {})
        sobres[dni_nuevo] = self._envolver_k_master(
            dni_nuevo, password_nuevo, k_master_activo
        )
        self.repo.guardar_json_atomico(
            self.repo.keystore_path, keystore, restrictivo=True
        )
        _logger.info(
            "Nuevo funcionario aprovisionado | Sobre K_master y certificado X.509 emitidos"
        )

    def rotar_contrasena_funcionario(
        self,
        dni: str,
        password_actual: str,
        password_nueva: str,
        k_master_activo: bytes,
    ) -> ec.EllipticCurvePrivateKey:
        """
        Re-cifra la clave privada PKCS#8 y re-envuelve K_master con la nueva contraseña
        del funcionario sin modificar la clave maestra ni los certificados X.509 emitidos.
        """
        ruta_key = self.repo.ruta_clave_funcionario(dni)
        key_pem_actual = self.repo.leer_bytes(ruta_key)
        clave_priv = FirmaDigitalECDSA.cargar_clave_privada_protegida(
            key_pem_actual, password_actual
        )

        nuevo_key_pem = FirmaDigitalECDSA.guardar_clave_privada_protegida(
            clave_priv, password_nueva
        )
        self.repo.guardar_bytes_atomico(ruta_key, nuevo_key_pem, restrictivo=True)

        keystore = self.repo.leer_json(self.repo.keystore_path)
        keystore["wrapped_master_keys"][dni] = self._envolver_k_master(
            dni, password_nueva, k_master_activo
        )
        self.repo.guardar_json_atomico(
            self.repo.keystore_path, keystore, restrictivo=True
        )
        _logger.info(
            "Rotación de credenciales de funcionario completada | PKCS#8 y Key Wrap actualizados"
        )
        return clave_priv

    def cargar_certificado_ca(self) -> x509.Certificate:
        """Carga el certificado público X.509 de la CA raíz del Ministerio."""
        if not self.repo.ca_cert_path.exists():
            raise ErrorSeguridadPKI(
                "No se encontró el certificado raíz de la CA del Ministerio (ca_cert.pem)."
            )
        pem = self.repo.leer_bytes(self.repo.ca_cert_path)
        return AutoridadCertificadoraPKI.cargar_certificado_pem(pem)
