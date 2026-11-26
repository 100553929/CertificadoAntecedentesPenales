"""
Capa de persistencia atómica y gestión segura de ficheros y directorios.

Centraliza las rutas de data/, keys/ y exports/, garantiza escrituras atómicas
mediante ficheros temporales + os.replace() y aplica permisos restrictivos
cuando el sistema operativo los soporta.
"""

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional

from src.exceptions import ErrorValidacion


class RepositorioArchivos:
    """Gestiona las rutas y operaciones de lectura/escritura atómica del sistema."""

    # Con una ruta opcional para pruebas
    def __init__(self, directorio_base: Optional[Path] = None) -> None:
        self.base_dir = Path(directorio_base) if directorio_base else Path.cwd()
        self.data_dir = self.base_dir / "data"
        self.keys_dir = self.base_dir / "keys"
        self.func_keys_dir = self.keys_dir / "funcionarios"
        self.exports_dir = self.base_dir / "exports"

        # Ficheros JSON de datos
        self.users_path = self.data_dir / "users.json"
        self.records_path = self.data_dir / "criminal_records.json"
        self.audit_log_path = self.data_dir / "audit_log.json"
        self.audit_anchor_path = self.data_dir / "audit_anchor.json"
        self.requests_path = self.data_dir / "requests.json"
        self.revocations_path = self.data_dir / "revocations.json"

        # Ficheros de claves y PKI
        self.keystore_path = self.keys_dir / "keystore.json"
        self.ca_cert_path = self.keys_dir / "ca_cert.pem"
        self.ca_key_path = self.keys_dir / "ca_private_key.pem"

    def ruta_clave_funcionario(self, dni: str) -> Path:
        """Devuelve la ruta de la clave privada PKCS#8 cifrada de un funcionario."""
        return self.func_keys_dir / f"{dni}_key.pem"

    def ruta_certificado_funcionario(self, dni: str) -> Path:
        """Devuelve la ruta del certificado X.509 PEM de un funcionario."""
        return self.func_keys_dir / f"{dni}_cert.pem"

    def ruta_certificado_exportado(self, certificado_id: str) -> Path:
        """Devuelve la ruta de exportación de un certificado penal emitido."""
        return self.exports_dir / f"certificado_{certificado_id}.json"


    def asegurar_directorios(self) -> None:
        """Crea la estructura de directorios necesaria con permisos seguros."""
        for directorio in (self.data_dir, self.exports_dir):
            directorio.mkdir(parents=True, exist_ok=True)
        for dir_sensible in (self.keys_dir, self.func_keys_dir):
            dir_sensible.mkdir(parents=True, exist_ok=True)
            # Ejecuta el if sólo si está en un sistema POSIX
            if os.name != "nt":
                try:
                    # 0o700 en directorios claves con rwx
                    os.chmod(dir_sensible, 0o700)
                except OSError:
                    pass


    @staticmethod
    def proteger_permisos_archivo(ruta: Path) -> None:
        """Aplica permisos de lectura/escritura solo para el propietario (0o600 en POSIX)."""
        if os.name != "nt":
            try:
                # 0o600 en ficheros sensibles con rw
                os.chmod(ruta, 0o600)
            except OSError:
                pass


    def leer_json(self, ruta: Path, defecto: Any = None) -> Any:
        """Lee y deserializa un fichero JSON. Devuelve `defecto` si aún no existe."""
        if not ruta.exists():
            return defecto
        try:
            with ruta.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise ErrorValidacion(
                f"El fichero JSON '{ruta.name}' está corrupto o no se puede leer: {exc}"
            ) from exc


    def guardar_json_atomico(
        self, ruta: Path, datos: Any, restrictivo: bool = False
    ) -> None:
        """Serializa y guarda JSON de forma atómica usando os.replace()."""
        contenido = json.dumps(datos, indent=2, ensure_ascii=False).encode("utf-8")
        self.guardar_bytes_atomico(ruta, contenido, restrictivo=restrictivo)


    def leer_bytes(self, ruta: Path) -> bytes:
        """Lee un fichero binario completo."""
        if not ruta.exists():
            raise ErrorValidacion(f"No se encontró el fichero requerido: '{ruta.name}'.")
        try:
            return ruta.read_bytes()
        except OSError as exc:
            raise ErrorValidacion(f"No se pudo leer '{ruta.name}': {exc}") from exc


    def guardar_bytes_atomico(
        self, ruta: Path, contenido: bytes, restrictivo: bool = False
    ) -> None:
        """Escribe bytes a un fichero temporal en el mismo directorio y reemplaza atómicamente."""
        ruta.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=ruta.parent,
                prefix=f".{ruta.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp.write(contenido)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp_path = Path(tmp.name)

            if restrictivo:
                self.proteger_permisos_archivo(tmp_path)

            os.replace(tmp_path, ruta)
            if restrictivo:
                self.proteger_permisos_archivo(ruta)
        except Exception:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise
