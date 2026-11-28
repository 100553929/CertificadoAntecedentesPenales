"""
Servicio de registro de auditoría autenticado con cadena HMAC-SHA256.

Cada entrada se registra en texto claro (auditable) con un número de secuencia
estricto y encadenada mediante `prev_hmac` al evento anterior. Además, un fichero
ancla autenticado (`audit_anchor.json`) impide el truncamiento silencioso del final
del registro.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.crypto.mac_auditoria import AutenticadorHMAC
from src.exceptions import ErrorSeguridadMAC
from src.logging_config import obtener_logger
from src.storage.repositorio import RepositorioArchivos
from src.validadores import serializar_json_canonico

_logger = obtener_logger("auditoria")


class ServicioAuditoria:
    """Gestiona la escritura encadenada y verificación integral de audit_log.json."""

    def __init__(self, repo: RepositorioArchivos) -> None:
        self.repo = repo

    @staticmethod
    def _cuerpo_canonico_entrada(entrada: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "seq": entrada["seq"],
            "timestamp_utc": entrada["timestamp_utc"],
            "actor_dni": entrada["actor_dni"],
            "actor_rol": entrada["actor_rol"],
            "accion": entrada["accion"],
            "objetivo_dni": entrada["objetivo_dni"],
            "detalles": entrada["detalles"],
            "prev_hmac": entrada["prev_hmac"],
            "algoritmo_mac": entrada["algoritmo_mac"],
        }

    def verificar_cadena_completa(self, k_hmac: bytes) -> Dict[str, Any]:
        """
        Verifica de extremo a extremo la cadena de auditoría HMAC-SHA256:
        - Autenticidad del ancla final (si existen eventos).
        - Secuencia monotónica 1..N sin saltos, duplicados ni reordenaciones.
        - Encadenamiento `prev_hmac` desde `HASH_GENESIS`.
        - Etiqueta HMAC-SHA256 en tiempo constante de cada entrada.
        - Coincidencia exacta de longitud y último HMAC frente al ancla.
        """
        entradas = self.repo.leer_json(self.repo.audit_log_path, defecto=[])
        if not isinstance(entradas, list):
            raise ErrorSeguridadMAC(
                "El fichero audit_log.json no contiene una lista válida de eventos."
            )

        ancla = self.repo.leer_json(self.repo.audit_anchor_path, defecto=None)

        if len(entradas) == 0:
            if ancla is not None:
                AutenticadorHMAC.verificar_ancla(k_hmac, ancla)
                if ancla["ultimo_seq"] != 0:
                    raise ErrorSeguridadMAC(
                        "Registro de auditoría vacío pero el ancla indica eventos previos (posible borrado total)."
                    )
            return {
                "valido": True,
                "total_eventos": 0,
                "ultimo_seq": 0,
                "ultimo_hmac": AutenticadorHMAC.HASH_GENESIS,
            }

        if ancla is None:
            raise ErrorSeguridadMAC(
                "Falta el ancla de integridad (audit_anchor.json) para un registro no vacío."
            )
        AutenticadorHMAC.verificar_ancla(k_hmac, ancla)

        prev_hmac_esperado = AutenticadorHMAC.HASH_GENESIS
        for seq_esperado, entrada in enumerate(entradas, start=1):
            if not isinstance(entrada, dict):
                raise ErrorSeguridadMAC(
                    f"Entrada #{seq_esperado} del registro de auditoría corrupta."
                )

            if entrada.get("seq") != seq_esperado:
                raise ErrorSeguridadMAC(
                    f"Secuencia rota en evento #{seq_esperado} (encontrado seq={entrada.get('seq')})."
                )

            if entrada.get("prev_hmac") != prev_hmac_esperado:
                raise ErrorSeguridadMAC(
                    f"Encadenamiento prev_hmac roto en evento seq={seq_esperado} (posible reordenación, borrado o repetición)."
                )

            if entrada.get("algoritmo_mac") != AutenticadorHMAC.NOMBRE_ALGORITMO:
                raise ErrorSeguridadMAC(
                    f"Algoritmo MAC inválido en evento seq={seq_esperado}."
                )

            try:
                cuerpo = self._cuerpo_canonico_entrada(entrada)
                etiqueta_hex = entrada["hmac"]
            except KeyError as exc:
                raise ErrorSeguridadMAC(
                    f"Faltan campos obligatorios en evento seq={seq_esperado}."
                ) from exc

            AutenticadorHMAC.verificar_mac(
                clave=k_hmac,
                mensaje=serializar_json_canonico(cuerpo),
                etiqueta_hex=etiqueta_hex,
            )
            prev_hmac_esperado = etiqueta_hex

        if (
            len(entradas) != ancla["ultimo_seq"]
            or prev_hmac_esperado != ancla["ultimo_hmac"]
        ):
            raise ErrorSeguridadMAC(
                "Inconsistencia entre audit_log.json y audit_anchor.json (posible truncamiento de cola)."
            )

        _logger.info(
            "Cadena de auditoría HMAC-SHA256 verificada OK | Eventos: %d",
            len(entradas),
        )
        return {
            "valido": True,
            "total_eventos": len(entradas),
            "ultimo_seq": len(entradas),
            "ultimo_hmac": prev_hmac_esperado,
        }

    def registrar_evento(
        self,
        k_hmac: bytes,
        actor_dni: str,
        actor_rol: str,
        accion: str,
        objetivo_dni: Optional[str] = None,
        detalles: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Verifica la integridad previa del log y añade un nuevo evento encadenado
        con HMAC-SHA256, actualizando el ancla de cabeza.
        """
        estado = self.verificar_cadena_completa(k_hmac)
        entradas: List[Dict[str, Any]] = self.repo.leer_json(
            self.repo.audit_log_path, defecto=[]
        )

        nuevo_seq = estado["ultimo_seq"] + 1
        prev_hmac = estado["ultimo_hmac"]
        cuerpo = {
            "seq": nuevo_seq,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "actor_dni": actor_dni,
            "actor_rol": actor_rol,
            "accion": accion,
            "objetivo_dni": objetivo_dni,
            "detalles": detalles or {},
            "prev_hmac": prev_hmac,
            "algoritmo_mac": AutenticadorHMAC.NOMBRE_ALGORITMO,
        }
        etiqueta = AutenticadorHMAC.calcular_mac(
            clave=k_hmac, mensaje=serializar_json_canonico(cuerpo)
        )
        evento_completo = {**cuerpo, "hmac": etiqueta}
        entradas.append(evento_completo)

        nueva_ancla = AutenticadorHMAC.calcular_ancla(
            clave=k_hmac, ultimo_seq=nuevo_seq, ultimo_hmac=etiqueta
        )
        self.repo.guardar_json_atomico(self.repo.audit_log_path, entradas)
        self.repo.guardar_json_atomico(
            self.repo.audit_anchor_path, nueva_ancla, restrictivo=True
        )
        return evento_completo

    def listar_eventos(
        self, k_hmac: bytes, limite: int = 20
    ) -> List[Dict[str, Any]]:
        """
        Valida la integridad completa de la cadena (fail-closed) y devuelve
        los últimos `limite` eventos registrados.
        """
        self.verificar_cadena_completa(k_hmac)
        entradas: List[Dict[str, Any]] = self.repo.leer_json(
            self.repo.audit_log_path, defecto=[]
        )
        if limite <= 0:
            return []
        return entradas[-limite:]
