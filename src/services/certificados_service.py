"""
Servicio de solicitud, emisión firmada (ECDSA + X.509), revocación y verificación
pública de Certificados de Antecedentes Penales.
"""

import hashlib
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.crypto.firma_digital import FirmaDigitalECDSA
from src.crypto.pki_x509 import AutoridadCertificadoraPKI
from src.exceptions import (
    ErrorAutorizacion,
    ErrorSeguridadFirma,
    ErrorValidacion,
)
from src.logging_config import obtener_logger
from src.services.auditoria_service import ServicioAuditoria
from src.services.auth_service import ServicioAutenticacion, SesionUsuario
from src.services.expedientes_service import ServicioExpedientes
from src.services.gestor_claves import GestorClaves
from src.storage.repositorio import RepositorioArchivos
from src.validadores import (
    normalizar_y_validar_dni,
    serializar_json_canonico,
    validar_texto_no_vacio,
)

_logger = obtener_logger("certificados")


class ServicioCertificados:
    """Gestiona el ciclo de vida completo de los certificados penales firmados."""

    ORGANISMO_EMISOR = "Ministerio de Justicia - Registro Central de Penados"

    def __init__(
        self,
        repo: RepositorioArchivos,
        gestor_claves: GestorClaves,
        auth_service: ServicioAutenticacion,
        expedientes_service: ServicioExpedientes,
        auditoria: ServicioAuditoria,
    ) -> None:
        self.repo = repo
        self.gestor_claves = gestor_claves
        self.auth = auth_service
        self.expedientes = expedientes_service
        self.auditoria = auditoria

    def solicitar_certificado(
        self, sesion_ciudadano: SesionUsuario, motivo: str
    ) -> Dict[str, Any]:
        """Permite a un ciudadano autenticado registrar una solicitud de certificado."""
        if not isinstance(sesion_ciudadano, SesionUsuario) or sesion_ciudadano.rol != "ciudadano":
            raise ErrorAutorizacion(
                "Solo un ciudadano autenticado puede solicitar su certificado."
            )

        motivo_limpio = validar_texto_no_vacio(motivo, "motivo", 3, 200)
        solicitudes = self.repo.leer_json(self.repo.requests_path, defecto=[])
        if not isinstance(solicitudes, list):
            raise ErrorValidacion("El fichero requests.json es inválido.")

        solicitud = {
            "solicitud_id": f"SOL-{os.urandom(4).hex().upper()}",
            "dni_ciudadano": sesion_ciudadano.dni,
            "nombre_ciudadano": sesion_ciudadano.nombre_completo,
            "motivo": motivo_limpio,
            "fecha_solicitud_utc": datetime.now(timezone.utc).isoformat(),
            "estado": "PENDIENTE",
            "certificado_id": None,
            "ruta_certificado": None,
        }
        solicitudes.append(solicitud)
        self.repo.guardar_json_atomico(self.repo.requests_path, solicitudes)
        _logger.info(
            "Solicitud de certificado registrada | ID: %s | Titular: %s",
            solicitud["solicitud_id"],
            sesion_ciudadano.dni,
        )
        return solicitud

    def listar_solicitudes(self, sesion: SesionUsuario) -> List[Dict[str, Any]]:
        """Lista solicitudes (todas para funcionario; solo las propias para ciudadano)."""
        if not isinstance(sesion, SesionUsuario):
            raise ErrorAutorizacion("Sesión inválida.")
        solicitudes = self.repo.leer_json(self.repo.requests_path, defecto=[])
        if sesion.rol == "funcionario":
            return list(solicitudes)
        if sesion.rol == "ciudadano":
            return [s for s in solicitudes if s.get("dni_ciudadano") == sesion.dni]
        raise ErrorAutorizacion("Su rol no permite consultar solicitudes.")

    def emitir_certificado(
        self,
        sesion_funcionario: SesionUsuario,
        dni_ciudadano: str,
        solicitud_id: Optional[str] = None,
        dias_validez: int = 90,
    ) -> Tuple[Dict[str, Any], Path]:
        """
        Emite un Certificado de Antecedentes Penales firmado digitalmente con ECDSA P-256
        y acompañado del certificado X.509 del funcionario emisor.
        """
        if (
            not isinstance(sesion_funcionario, SesionUsuario)
            or sesion_funcionario.rol != "funcionario"
            or sesion_funcionario.claves_funcionario is None
            or sesion_funcionario.claves_funcionario.clave_privada_ecdsa is None
            or sesion_funcionario.claves_funcionario.certificado_x509_pem is None
        ):
            raise ErrorAutorizacion(
                "Solo un funcionario autenticado puede emitir certificados firmados."
            )
        if not isinstance(dias_validez, int) or dias_validez <= 0:
            raise ErrorValidacion("Los días de validez del certificado deben ser positivos.")

        dni_norm = normalizar_y_validar_dni(dni_ciudadano)
        usuario_titular = self.auth.obtener_usuario(dni_norm)
        if not usuario_titular:
            raise ErrorValidacion(
                f"El ciudadano con DNI/NIE '{dni_norm}' no está registrado en el sistema."
            )

        # Descifrar expediente penal interno (verificando AAD + tag GCM)
        expediente = self.expedientes._leer_expediente_interno(
            sesion_funcionario.claves_funcionario.k_db, dni_norm
        )
        antecedentes_vigentes = [
            {
                "antecedente_id": ant["antecedente_id"],
                "delito": ant["delito"],
                "juzgado": ant["juzgado"],
                "fecha_sentencia": ant["fecha_sentencia"],
                "pena": ant["pena"],
                "estado": ant["estado"],
            }
            for ant in expediente["antecedentes"]
            if ant.get("estado") == "VIGENTE"
        ]

        ahora = datetime.now(timezone.utc)
        caducidad = ahora + timedelta(days=dias_validez)
        certificado_id = (
            f"CERT-{ahora.strftime('%Y%m%d')}-{os.urandom(4).hex().upper()}"
        )

        if antecedentes_vigentes:
            declaracion = (
                f"CONSTA(N) {len(antecedentes_vigentes)} ANTECEDENTE(S) PENAL(ES) VIGENTE(S)"
            )
        else:
            declaracion = "CARECE DE ANTECEDENTES PENALES"

        datos_certificado = {
            "version": "1.0",
            "certificado_id": certificado_id,
            "organismo": self.ORGANISMO_EMISOR,
            "fecha_emision_utc": ahora.isoformat(),
            "fecha_caducidad_utc": caducidad.isoformat(),
            "nonce_unico": os.urandom(16).hex(),
            "titular": {
                "dni": dni_norm,
                "nombre_completo": usuario_titular["nombre_completo"],
            },
            "emisor": {
                "dni": sesion_funcionario.dni,
                "nombre_completo": sesion_funcionario.nombre_completo,
            },
            "tiene_antecedentes": len(antecedentes_vigentes) > 0,
            "antecedentes": antecedentes_vigentes,
            "declaracion": declaracion,
        }

        datos_canonicos = serializar_json_canonico(datos_certificado)
        paquete_firma = FirmaDigitalECDSA.firmar(
            clave_privada=sesion_funcionario.claves_funcionario.clave_privada_ecdsa,
            datos=datos_canonicos,
        )

        paquete_certificado = {
            "datos_certificado": datos_certificado,
            "firma_digital": paquete_firma,
            "certificado_emisor_pem": (
                sesion_funcionario.claves_funcionario.certificado_x509_pem.decode("ascii")
            ),
        }

        ruta_salida = self.repo.ruta_certificado_exportado(certificado_id)
        self.repo.guardar_json_atomico(ruta_salida, paquete_certificado)

        if solicitud_id:
            solicitudes = self.repo.leer_json(self.repo.requests_path, defecto=[])
            actualizada = False
            for sol in solicitudes:
                if sol.get("solicitud_id") == solicitud_id and sol.get("dni_ciudadano") == dni_norm:
                    sol["estado"] = "EMITIDA"
                    sol["certificado_id"] = certificado_id
                    sol["ruta_certificado"] = str(ruta_salida)
                    actualizada = True
                    break
            if actualizada:
                self.repo.guardar_json_atomico(self.repo.requests_path, solicitudes)

        self.auditoria.registrar_evento(
            k_hmac=sesion_funcionario.claves_funcionario.k_hmac,
            actor_dni=sesion_funcionario.dni,
            actor_rol=sesion_funcionario.rol,
            accion="EMITIR_CERTIFICADO",
            objetivo_dni=dni_norm,
            detalles={
                "certificado_id": certificado_id,
                "tiene_antecedentes": datos_certificado["tiene_antecedentes"],
                "hash_sha256": paquete_firma["hash_sha256_datos"],
            },
        )
        _logger.info(
            "Certificado emitido y firmado | ID: %s | Titular: %s | Emisor: %s",
            certificado_id,
            dni_norm,
            sesion_funcionario.dni,
        )
        return paquete_certificado, ruta_salida

    def revocar_certificado(
        self,
        sesion_funcionario: SesionUsuario,
        certificado_id: str,
        motivo: str,
    ) -> Dict[str, Any]:
        """
        Registra la revocación firmada digitalmente de un certificado emitido
        en data/revocations.json para impedir su aceptación futura.
        """
        if (
            not isinstance(sesion_funcionario, SesionUsuario)
            or sesion_funcionario.rol != "funcionario"
            or sesion_funcionario.claves_funcionario is None
            or sesion_funcionario.claves_funcionario.clave_privada_ecdsa is None
            or sesion_funcionario.claves_funcionario.certificado_x509_pem is None
        ):
            raise ErrorAutorizacion(
                "Solo un funcionario autenticado puede revocar certificados."
            )

        cert_id_limpio = validar_texto_no_vacio(certificado_id, "certificado_id", 6, 64).upper()
        motivo_limpio = validar_texto_no_vacio(motivo, "motivo", 3, 200)

        revocaciones = self.repo.leer_json(self.repo.revocations_path, defecto=[])
        if not isinstance(revocaciones, list):
            raise ErrorValidacion("El fichero revocations.json es inválido.")

        for rev in revocaciones:
            if rev.get("datos_revocacion", {}).get("certificado_id") == cert_id_limpio:
                raise ErrorValidacion(f"El certificado '{cert_id_limpio}' ya estaba revocado.")

        datos_revocacion = {
            "certificado_id": cert_id_limpio,
            "motivo": motivo_limpio,
            "revocado_en_utc": datetime.now(timezone.utc).isoformat(),
            "emisor_dni": sesion_funcionario.dni,
        }
        paquete_firma = FirmaDigitalECDSA.firmar(
            clave_privada=sesion_funcionario.claves_funcionario.clave_privada_ecdsa,
            datos=serializar_json_canonico(datos_revocacion),
        )
        registro = {
            "datos_revocacion": datos_revocacion,
            "firma_digital": paquete_firma,
            "certificado_emisor_pem": (
                sesion_funcionario.claves_funcionario.certificado_x509_pem.decode("ascii")
            ),
        }
        revocaciones.append(registro)
        self.repo.guardar_json_atomico(self.repo.revocations_path, revocaciones)

        self.auditoria.registrar_evento(
            k_hmac=sesion_funcionario.claves_funcionario.k_hmac,
            actor_dni=sesion_funcionario.dni,
            actor_rol=sesion_funcionario.rol,
            accion="REVOCAR_CERTIFICADO",
            objetivo_dni=None,
            detalles={"certificado_id": cert_id_limpio, "motivo": motivo_limpio},
        )
        _logger.info("Certificado revocado | ID: %s", cert_id_limpio)
        return registro

    def _comprobar_lista_revocaciones(
        self, certificado_id: str, momento_utc: datetime
    ) -> None:
        revocaciones = self.repo.leer_json(self.repo.revocations_path, defecto=[])
        if not isinstance(revocaciones, list):
            raise ErrorSeguridadFirma("El registro de revocaciones está corrupto.")
        if not revocaciones:
            return

        cert_ca = self.gestor_claves.cargar_certificado_ca()
        for rev in revocaciones:
            try:
                datos_rev = rev["datos_revocacion"]
                firma_b64 = rev["firma_digital"]["firma_b64"]
                cert_pem = rev["certificado_emisor_pem"].encode("ascii")
                emisor_dni = datos_rev["emisor_dni"]
            except (KeyError, AttributeError, UnicodeEncodeError) as exc:
                raise ErrorSeguridadFirma(
                    "Registro de revocación malformado."
                ) from exc

            cert_func = AutoridadCertificadoraPKI.cargar_certificado_pem(cert_pem)
            clave_pub = AutoridadCertificadoraPKI.verificar_certificado_funcionario(
                cert_func=cert_func,
                cert_ca=cert_ca,
                dni_esperado=emisor_dni,
                momento_utc=momento_utc,
            )
            FirmaDigitalECDSA.verificar(
                clave_publica=clave_pub,
                datos=serializar_json_canonico(datos_rev),
                firma_b64=firma_b64,
            )
            if datos_rev.get("certificado_id") == certificado_id:
                _logger.warning(
                    "Verificación certificado RECHAZADA | Certificado REVOCADO: %s",
                    certificado_id,
                )
                raise ErrorSeguridadFirma(
                    f"Certificado '{certificado_id}' REVOCADO (motivo: {datos_rev.get('motivo')})."
                )

    def verificar_certificado_archivo(
        self,
        ruta_certificado: Path,
        comprobar_revocaciones: bool = True,
        momento_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Carga un archivo JSON de certificado externo y ejecuta verificación fail-closed."""
        paquete = self.repo.leer_json(Path(ruta_certificado))
        return self.verificar_certificado_dict(
            paquete_cert=paquete,
            comprobar_revocaciones=comprobar_revocaciones,
            momento_utc=momento_utc,
        )

    def verificar_certificado_dict(
        self,
        paquete_cert: Dict[str, Any],
        comprobar_revocaciones: bool = True,
        momento_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Verifica criptográficamente un certificado emitido (operación pública sin
        necesidad de secretos):
        1. Valida estructura JSON completa.
        2. Valida cadena X.509 del emisor contra la CA del Ministerio + DNI emisor.
        3. Verifica firma digital ECDSA-SHA256 sobre el JSON canónico.
        4. Verifica ventana de vigencia temporal del certificado penal.
        5. Verifica lista de revocaciones firmada.
        """
        if not isinstance(paquete_cert, dict):
            raise ErrorValidacion("El certificado debe ser un objeto JSON válido.")

        try:
            datos_cert = paquete_cert["datos_certificado"]
            firma_info = paquete_cert["firma_digital"]
            cert_emisor_pem_str = paquete_cert["certificado_emisor_pem"]
            firma_b64 = firma_info["firma_b64"]
            emisor_dni = datos_cert["emisor"]["dni"]
            certificado_id = datos_cert["certificado_id"]
            fecha_emision_str = datos_cert["fecha_emision_utc"]
            fecha_caducidad_str = datos_cert["fecha_caducidad_utc"]
        except (KeyError, TypeError) as exc:
            raise ErrorValidacion(
                "Estructura del certificado incompleta o manipulada."
            ) from exc

        ahora = momento_utc or datetime.now(timezone.utc)
        if ahora.tzinfo is None:
            ahora = ahora.replace(tzinfo=timezone.utc)

        # 1. Verificar certificado X.509 del funcionario frente a CA Raíz
        cert_ca = self.gestor_claves.cargar_certificado_ca()
        cert_emisor = AutoridadCertificadoraPKI.cargar_certificado_pem(
            cert_emisor_pem_str.encode("ascii")
        )
        clave_pub_emisor = AutoridadCertificadoraPKI.verificar_certificado_funcionario(
            cert_func=cert_emisor,
            cert_ca=cert_ca,
            dni_esperado=emisor_dni,
            momento_utc=ahora,
        )

        # 2. Verificar firma ECDSA-SHA256 sobre serialización canónica
        datos_canonicos = serializar_json_canonico(datos_cert)
        hash_calculado = hashlib.sha256(datos_canonicos).hexdigest()
        hash_declarado = firma_info.get("hash_sha256_datos")
        if hash_declarado is not None and hash_declarado != hash_calculado:
            raise ErrorSeguridadFirma(
                "El resumen SHA-256 declarado en la firma no coincide con el documento."
            )

        FirmaDigitalECDSA.verificar(
            clave_publica=clave_pub_emisor,
            datos=datos_canonicos,
            firma_b64=firma_b64,
        )

        # 3. Verificar vigencia temporal del certificado penal
        try:
            fecha_emision = datetime.fromisoformat(fecha_emision_str)
            fecha_caducidad = datetime.fromisoformat(fecha_caducidad_str)
        except ValueError as exc:
            raise ErrorValidacion("Fechas del certificado con formato inválido.") from exc

        if fecha_emision.tzinfo is None:
            fecha_emision = fecha_emision.replace(tzinfo=timezone.utc)
        if fecha_caducidad.tzinfo is None:
            fecha_caducidad = fecha_caducidad.replace(tzinfo=timezone.utc)

        if ahora < fecha_emision or ahora > fecha_caducidad:
            raise ErrorSeguridadFirma(
                f"El certificado '{certificado_id}' está caducado o fuera de su ventana de validez."
            )

        # 4. Comprobar revocaciones firmadas
        if comprobar_revocaciones:
            self._comprobar_lista_revocaciones(certificado_id, momento_utc=ahora)

        return {
            "valido": True,
            "certificado_id": certificado_id,
            "titular": datos_cert["titular"],
            "emisor": datos_cert["emisor"],
            "tiene_antecedentes": datos_cert["tiene_antecedentes"],
            "declaracion": datos_cert["declaracion"],
            "fecha_emision_utc": fecha_emision_str,
            "fecha_caducidad_utc": fecha_caducidad_str,
            "cadena_pki_valida": True,
            "firma_valida": True,
            "vigente": True,
            "revocado": False,
        }

    def listar_certificados_ciudadano(
        self, sesion_ciudadano: SesionUsuario
    ) -> List[Dict[str, Any]]:
        """Devuelve la lista de certificados exportados pertenecientes al ciudadano."""
        if not isinstance(sesion_ciudadano, SesionUsuario) or sesion_ciudadano.rol != "ciudadano":
            raise ErrorAutorizacion("Solo disponible para ciudadanos autenticados.")

        resultados: List[Dict[str, Any]] = []
        if not self.repo.exports_dir.exists():
            return resultados

        for ruta in sorted(self.repo.exports_dir.glob("certificado_*.json")):
            try:
                paquete = self.repo.leer_json(ruta)
                datos = paquete.get("datos_certificado", {})
                if datos.get("titular", {}).get("dni") == sesion_ciudadano.dni:
                    resultados.append(
                        {
                            "certificado_id": datos.get("certificado_id"),
                            "fecha_emision_utc": datos.get("fecha_emision_utc"),
                            "declaracion": datos.get("declaracion"),
                            "ruta": str(ruta),
                        }
                    )
            except ErrorValidacion:
                continue
        return resultados
