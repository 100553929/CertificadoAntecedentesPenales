"""
Servicio de gestión confidencial de expedientes penales en reposo (AES-256-GCM).

Todos los antecedentes se cifran en data/criminal_records.json con K_db y
vinculando el DNI del titular mediante Datos Asociados Autenticados (AAD) para
prevenir ataques de intercambio o copia de registros entre ciudadanos.
"""

import os
from datetime import datetime, timezone
from typing import Any, Dict

from src.crypto.cifrado_aead import CifradorAESGCM
from src.exceptions import ErrorAutorizacion, ErrorValidacion
from src.logging_config import obtener_logger
from src.services.auditoria_service import ServicioAuditoria
from src.services.auth_service import SesionUsuario
from src.storage.repositorio import RepositorioArchivos
from src.validadores import (
    ESTADOS_ANTECEDENTE,
    normalizar_y_validar_dni,
    validar_texto_no_vacio,
)

_logger = obtener_logger("expedientes")


class ServicioExpedientes:
    """Gestiona los expedientes penales cifrados con AES-256-GCM + AAD."""

    def __init__(
        self, repo: RepositorioArchivos, auditoria: ServicioAuditoria
    ) -> None:
        self.repo = repo
        self.auditoria = auditoria

    @staticmethod
    def _exigir_funcionario(sesion: SesionUsuario) -> bytes:
        if (
            not isinstance(sesion, SesionUsuario)
            or sesion.rol != "funcionario"
            or sesion.claves_funcionario is None
            or sesion.claves_funcionario.k_db is None
        ):
            raise ErrorAutorizacion(
                "Acceso denegado: solo un funcionario autenticado puede acceder a expedientes penales."
            )
        return sesion.claves_funcionario.k_db

    @staticmethod
    def aad_expediente(dni_ciudadano: str) -> bytes:
        """Construye los Datos Asociados Autenticados (AAD) ligados al DNI del titular."""
        return f"EXPEDIENTE_PENAL|v1|{dni_ciudadano}".encode("utf-8")

    def _cargar_indice(self) -> Dict[str, Any]:
        datos = self.repo.leer_json(self.repo.records_path, defecto={})
        if not isinstance(datos, dict):
            raise ErrorValidacion("El fichero criminal_records.json tiene formato inválido.")
        return datos

    def _leer_expediente_interno(
        self, k_db: bytes, dni_ciudadano: str
    ) -> Dict[str, Any]:
        indice = self._cargar_indice()
        entrada = indice.get(dni_ciudadano)
        if not entrada:
            return {"dni": dni_ciudadano, "antecedentes": []}

        if not isinstance(entrada, dict) or "paquete_cifrado" not in entrada:
            raise ErrorValidacion("Entrada de expediente corrupta en base de datos.")

        expediente = CifradorAESGCM.descifrar_json(
            clave=k_db,
            paquete=entrada["paquete_cifrado"],
            datos_asociados_esperados=self.aad_expediente(dni_ciudadano),
        )
        if not isinstance(expediente, dict) or "antecedentes" not in expediente:
            raise ErrorValidacion("Contenido descifrado del expediente inválido.")
        return expediente

    def consultar_expediente(
        self, sesion: SesionUsuario, dni_ciudadano: str
    ) -> Dict[str, Any]:
        """Descifra y devuelve el expediente penal de un ciudadano, auditando el acceso."""
        k_db = self._exigir_funcionario(sesion)
        dni_norm = normalizar_y_validar_dni(dni_ciudadano)
        expediente = self._leer_expediente_interno(k_db, dni_norm)

        self.auditoria.registrar_evento(
            k_hmac=sesion.claves_funcionario.k_hmac,
            actor_dni=sesion.dni,
            actor_rol=sesion.rol,
            accion="CONSULTAR_EXPEDIENTE",
            objetivo_dni=dni_norm,
            detalles={"total_registros": len(expediente["antecedentes"])},
        )
        return expediente

    def anadir_antecedente(
        self,
        sesion: SesionUsuario,
        dni_ciudadano: str,
        delito: str,
        juzgado: str,
        fecha_sentencia: str,
        pena: str,
        estado: str = "VIGENTE",
    ) -> Dict[str, Any]:
        """
        Añade un antecedente penal al expediente del ciudadano y lo cifra en reposo
        con un nuevo nonce aleatorio de 12 bytes y AAD vinculado al DNI.
        """
        k_db = self._exigir_funcionario(sesion)
        dni_norm = normalizar_y_validar_dni(dni_ciudadano)

        delito_limpio = validar_texto_no_vacio(delito, "delito", 3, 300)
        juzgado_limpio = validar_texto_no_vacio(juzgado, "juzgado", 3, 200)
        fecha_limpia = validar_texto_no_vacio(fecha_sentencia, "fecha_sentencia", 8, 30)
        pena_limpia = validar_texto_no_vacio(pena, "pena", 2, 200)
        estado_norm = estado.strip().upper()
        if estado_norm not in ESTADOS_ANTECEDENTE:
            raise ErrorValidacion(
                f"Estado de antecedente inválido '{estado}'. Use VIGENTE o CANCELADO."
            )

        # Validar formato fecha ISO YYYY-MM-DD
        try:
            datetime.strptime(fecha_limpia, "%Y-%m-%d")
        except ValueError as exc:
            raise ErrorValidacion(
                "La fecha de sentencia debe tener formato YYYY-MM-DD."
            ) from exc

        expediente = self._leer_expediente_interno(k_db, dni_norm)
        nuevo_registro = {
            "antecedente_id": f"ANT-{os.urandom(4).hex().upper()}",
            "delito": delito_limpio,
            "juzgado": juzgado_limpio,
            "fecha_sentencia": fecha_limpia,
            "pena": pena_limpia,
            "estado": estado_norm,
            "registrado_por": sesion.dni,
            "registrado_en_utc": datetime.now(timezone.utc).isoformat(),
        }
        expediente["antecedentes"].append(nuevo_registro)

        paquete_cifrado = CifradorAESGCM.cifrar_json(
            clave=k_db,
            datos=expediente,
            datos_asociados=self.aad_expediente(dni_norm),
        )

        indice = self._cargar_indice()
        indice[dni_norm] = {
            "dni_titular": dni_norm,
            "actualizado_en_utc": datetime.now(timezone.utc).isoformat(),
            "paquete_cifrado": paquete_cifrado,
        }
        self.repo.guardar_json_atomico(self.repo.records_path, indice, restrictivo=True)

        self.auditoria.registrar_evento(
            k_hmac=sesion.claves_funcionario.k_hmac,
            actor_dni=sesion.dni,
            actor_rol=sesion.rol,
            accion="REGISTRAR_ANTECEDENTE",
            objetivo_dni=dni_norm,
            detalles={"antecedente_id": nuevo_registro["antecedente_id"], "estado": estado_norm},
        )
        _logger.info(
            "Antecedente cifrado y guardado | Titular: %s | ID: %s",
            dni_norm,
            nuevo_registro["antecedente_id"],
        )
        return nuevo_registro

    def cancelar_antecedente(
        self,
        sesion: SesionUsuario,
        dni_ciudadano: str,
        antecedente_id: str,
    ) -> Dict[str, Any]:
        """Marca un antecedente existente como CANCELADO y re-cifra con nuevo nonce."""
        k_db = self._exigir_funcionario(sesion)
        dni_norm = normalizar_y_validar_dni(dni_ciudadano)
        id_limpio = validar_texto_no_vacio(antecedente_id, "antecedente_id", 4, 40).upper()

        expediente = self._leer_expediente_interno(k_db, dni_norm)
        objetivo = None
        for ant in expediente["antecedentes"]:
            if ant.get("antecedente_id") == id_limpio:
                ant["estado"] = "CANCELADO"
                ant["cancelado_por"] = sesion.dni
                ant["cancelado_en_utc"] = datetime.now(timezone.utc).isoformat()
                objetivo = ant
                break

        if objetivo is None:
            raise ErrorValidacion(
                f"No se encontró el antecedente '{id_limpio}' en el expediente de '{dni_norm}'."
            )

        paquete_cifrado = CifradorAESGCM.cifrar_json(
            clave=k_db,
            datos=expediente,
            datos_asociados=self.aad_expediente(dni_norm),
        )
        indice = self._cargar_indice()
        indice[dni_norm] = {
            "dni_titular": dni_norm,
            "actualizado_en_utc": datetime.now(timezone.utc).isoformat(),
            "paquete_cifrado": paquete_cifrado,
        }
        self.repo.guardar_json_atomico(self.repo.records_path, indice, restrictivo=True)

        self.auditoria.registrar_evento(
            k_hmac=sesion.claves_funcionario.k_hmac,
            actor_dni=sesion.dni,
            actor_rol=sesion.rol,
            accion="CANCELAR_ANTECEDENTE",
            objetivo_dni=dni_norm,
            detalles={"antecedente_id": id_limpio},
        )
        return objetivo
