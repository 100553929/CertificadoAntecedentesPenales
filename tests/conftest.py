"""Fixtures compartidas para la suite de pruebas del sistema."""

import logging
from dataclasses import dataclass
from pathlib import Path

import pytest

from src.logging_config import configurar_logging
from src.services.auditoria_service import ServicioAuditoria
from src.services.auth_service import ServicioAutenticacion, SesionUsuario
from src.services.certificados_service import ServicioCertificados
from src.services.expedientes_service import ServicioExpedientes
from src.services.gestor_claves import GestorClaves
from src.storage.repositorio import RepositorioArchivos


@pytest.fixture(autouse=True)
def silenciar_logs_consola():
    """Evita saturar la salida de pytest manteniendo activo el logger."""
    configurar_logging(nivel=logging.WARNING, mostrar_consola=False)


@dataclass
class EntornoSistema:
    base_dir: Path
    repo: RepositorioArchivos
    gestor_claves: GestorClaves
    auditoria: ServicioAuditoria
    auth: ServicioAutenticacion
    expedientes: ServicioExpedientes
    certificados: ServicioCertificados
    admin_dni: str
    admin_pass: str
    ca_pass: str
    sesion_admin: SesionUsuario


@pytest.fixture
def entorno_sistema(tmp_path: Path) -> EntornoSistema:
    """Crea un entorno aislado e inicializado con un funcionario administrador."""
    repo = RepositorioArchivos(tmp_path)
    gestor_claves = GestorClaves(repo)
    auditoria = ServicioAuditoria(repo)
    auth = ServicioAutenticacion(repo, gestor_claves, auditoria)
    expedientes = ServicioExpedientes(repo, auditoria)
    certificados = ServicioCertificados(
        repo, gestor_claves, auth, expedientes, auditoria
    )

    admin_dni = "12345678Z"
    admin_pass = "Adm1n#Justicia!2026"
    ca_pass = "CaRaiz#Segura!2026"

    sesion_admin = auth.inicializar_sistema(
        admin_dni=admin_dni,
        admin_nombre="Ana Garcia Lopez",
        admin_password=admin_pass,
        ca_password=ca_pass,
    )

    entorno = EntornoSistema(
        base_dir=tmp_path,
        repo=repo,
        gestor_claves=gestor_claves,
        auditoria=auditoria,
        auth=auth,
        expedientes=expedientes,
        certificados=certificados,
        admin_dni=admin_dni,
        admin_pass=admin_pass,
        ca_pass=ca_pass,
        sesion_admin=sesion_admin,
    )
    yield entorno
    sesion_admin.cerrar()
