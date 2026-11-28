"""
Servicio de registro, autenticación multifactor, control de bloqueo por fuerza bruta
y gestión segura de credenciales de usuarios.

Roles del sistema:
- `funcionario`: registra antecedentes, emite/revoca certificados, consulta auditoría.
- `ciudadano`: solicita y descarga sus certificados de antecedentes penales.
- `verificador`: entidad externa que comprueba la validez criptográfica de certificados.
"""

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from src.crypto.autenticacion_kdf import GestorAutenticacionKDF, GestorTOTP
from src.crypto.cifrado_aead import CifradorAESGCM
from src.exceptions import (
    ErrorAutenticacion,
    ErrorAutorizacion,
    ErrorCuentaBloqueada,
    ErrorGestionClaves,
    ErrorSeguridadCifrado,
    ErrorValidacion,
)
from src.logging_config import obtener_logger
from src.services.auditoria_service import ServicioAuditoria
from src.services.gestor_claves import ContextoClavesFuncionario, GestorClaves
from src.storage.repositorio import RepositorioArchivos
from src.validadores import (
    normalizar_y_validar_dni,
    validar_contrasena_robusta,
    validar_nombre_completo,
    validar_rol,
)

_logger = obtener_logger("auth")


@dataclass
class SesionUsuario:
    """Representa una sesión autenticada en memoria RAM."""

    dni: str
    nombre_completo: str
    rol: str
    es_admin: bool
    iniciada_en_utc: str
    claves_funcionario: Optional[ContextoClavesFuncionario] = None
    kek_personal: Optional[bytes] = None

    def cerrar(self) -> None:
        """Limpia todas las claves en RAM asociadas a la sesión."""
        if self.claves_funcionario is not None:
            self.claves_funcionario.limpiar()
            self.claves_funcionario = None
        self.kek_personal = None


class ServicioAutenticacion:
    """Gestiona usuarios en data/users.json, logins con PBKDF2 + TOTP y bloqueo."""

    MAX_INTENTOS_FALLIDOS = 5
    MINUTOS_BLOQUEO = 5

    def __init__(
        self,
        repo: RepositorioArchivos,
        gestor_claves: GestorClaves,
        auditoria: ServicioAuditoria,
    ) -> None:
        self.repo = repo
        self.gestor_claves = gestor_claves
        self.auditoria = auditoria

    @staticmethod
    def _aad_totp(dni: str) -> bytes:
        return f"TOTP_SECRET|v1|{dni}".encode("utf-8")

    def _cargar_usuarios(self) -> Dict[str, Dict[str, Any]]:
        usuarios = self.repo.leer_json(self.repo.users_path, defecto={})
        if not isinstance(usuarios, dict):
            raise ErrorValidacion("El fichero users.json tiene un formato inválido.")
        return usuarios

    def _guardar_usuarios(self, usuarios: Dict[str, Dict[str, Any]]) -> None:
        self.repo.guardar_json_atomico(self.repo.users_path, usuarios, restrictivo=True)

    def sistema_inicializado(self) -> bool:
        """Indica si ya existe infraestructura de claves y un funcionario administrador."""
        return self.gestor_claves.sistema_inicializado() and self.repo.users_path.exists()

    def obtener_usuario(self, dni: str) -> Optional[Dict[str, Any]]:
        """Devuelve una copia del registro de usuario (sin exponer secretos en claro)."""
        dni_norm = normalizar_y_validar_dni(dni)
        usuarios = self._cargar_usuarios()
        usuario = usuarios.get(dni_norm)
        return dict(usuario) if usuario else None

    @staticmethod
    def _crear_registro_usuario(
        dni: str,
        nombre_completo: str,
        rol: str,
        contrasena: str,
        es_admin: bool = False,
    ) -> tuple[Dict[str, Any], bytes]:
        password_hash = GestorAutenticacionKDF.crear_hash_contrasena(contrasena)
        totp_kek_salt = GestorAutenticacionKDF.generar_salt()
        kek_personal = GestorAutenticacionKDF.derivar_clave(
            contrasena=contrasena,
            salt=totp_kek_salt,
            iteraciones=GestorAutenticacionKDF.ITERACIONES_DEFECTO,
            longitud=32,
        )
        registro = {
            "dni": dni,
            "nombre_completo": nombre_completo,
            "rol": rol,
            "es_admin": es_admin,
            "password_hash": password_hash,
            "totp_habilitado": False,
            "totp_kek_salt_b64": base64.b64encode(totp_kek_salt).decode("ascii"),
            "totp_paquete_cifrado": None,
            "ultimo_totp_step": None,
            "intentos_fallidos": 0,
            "bloqueado_hasta_utc": None,
            "creado_en_utc": datetime.now(timezone.utc).isoformat(),
        }
        return registro, kek_personal

    def inicializar_sistema(
        self,
        admin_dni: str,
        admin_nombre: str,
        admin_password: str,
        ca_password: Optional[str] = None,
    ) -> SesionUsuario:
        """
        Primer arranque del Ministerio de Justicia: crea CA, K_master, usuario
        funcionario administrador y abre su sesión activa.
        """
        if self.sistema_inicializado():
            raise ErrorGestionClaves(
                "El sistema ya se encuentra inicializado."
            )

        dni_norm = normalizar_y_validar_dni(admin_dni)
        nombre_norm = validar_nombre_completo(admin_nombre)
        validar_contrasena_robusta(admin_password, dni=dni_norm)
        if ca_password is not None:
            validar_contrasena_robusta(ca_password, dni=dni_norm)

        self.repo.asegurar_directorios()
        claves_func = self.gestor_claves.inicializar_infraestructura(
            admin_dni=dni_norm,
            admin_nombre=nombre_norm,
            admin_password=admin_password,
            ca_password=ca_password,
        )

        registro_admin, kek_personal = self._crear_registro_usuario(
            dni=dni_norm,
            nombre_completo=nombre_norm,
            rol="funcionario",
            contrasena=admin_password,
            es_admin=True,
        )
        usuarios = {dni_norm: registro_admin}
        self._guardar_usuarios(usuarios)

        self.auditoria.registrar_evento(
            k_hmac=claves_func.k_hmac,
            actor_dni=dni_norm,
            actor_rol="funcionario",
            accion="INICIALIZAR_SISTEMA",
            objetivo_dni=dni_norm,
            detalles={"es_admin": True, "algoritmo_firma": "ECDSA-SHA256"},
        )
        _logger.info("Sistema inicializado y sesión de administrador iniciada (%s)", dni_norm)

        return SesionUsuario(
            dni=dni_norm,
            nombre_completo=nombre_norm,
            rol="funcionario",
            es_admin=True,
            iniciada_en_utc=datetime.now(timezone.utc).isoformat(),
            claves_funcionario=claves_func,
            kek_personal=kek_personal,
        )

    def registrar_usuario_publico(
        self,
        dni: str,
        nombre_completo: str,
        rol: str,
        contrasena: str,
    ) -> Dict[str, Any]:
        """Registra un usuario Ciudadano o Entidad Verificadora."""
        rol_norm = validar_rol(rol)
        if rol_norm == "funcionario":
            raise ErrorAutorizacion(
                "Los funcionarios solo pueden ser dados de alta por un funcionario administrador."
            )

        dni_norm = normalizar_y_validar_dni(dni)
        nombre_norm = validar_nombre_completo(nombre_completo)
        validar_contrasena_robusta(contrasena, dni=dni_norm)

        self.repo.asegurar_directorios()
        usuarios = self._cargar_usuarios()
        if dni_norm in usuarios:
            raise ErrorValidacion(f"Ya existe un usuario registrado con DNI/NIE '{dni_norm}'.")

        registro, _ = self._crear_registro_usuario(
            dni=dni_norm,
            nombre_completo=nombre_norm,
            rol=rol_norm,
            contrasena=contrasena,
            es_admin=False,
        )
        usuarios[dni_norm] = registro
        self._guardar_usuarios(usuarios)
        _logger.info("Usuario público registrado | Rol: %s | DNI: %s", rol_norm, dni_norm)
        return {
            "dni": dni_norm,
            "nombre_completo": nombre_norm,
            "rol": rol_norm,
        }

    def registrar_ciudadano(
        self, dni: str, nombre_completo: str, contrasena: str
    ) -> Dict[str, Any]:
        """Atajo explícito para registrar un ciudadano."""
        return self.registrar_usuario_publico(dni, nombre_completo, "ciudadano", contrasena)

    def registrar_verificador(
        self, dni: str, nombre_completo: str, contrasena: str
    ) -> Dict[str, Any]:
        """Atajo explícito para registrar una entidad verificadora."""
        return self.registrar_usuario_publico(dni, nombre_completo, "verificador", contrasena)

    def registrar_funcionario(
        self,
        sesion_admin: SesionUsuario,
        dni: str,
        nombre_completo: str,
        contrasena: str,
        ca_password: str,
        es_admin: bool = False,
    ) -> Dict[str, Any]:
        """
        Da de alta a un nuevo funcionario (requiere sesión de funcionario administrador,
        contraseña de la CA para emitir su X.509 y envuelve K_master).
        """
        if (
            not isinstance(sesion_admin, SesionUsuario)
            or sesion_admin.rol != "funcionario"
            or not sesion_admin.es_admin
            or sesion_admin.claves_funcionario is None
            or sesion_admin.claves_funcionario.k_master is None
        ):
            raise ErrorAutorizacion(
                "Solo un funcionario administrador con sesión activa puede registrar funcionarios."
            )

        dni_norm = normalizar_y_validar_dni(dni)
        nombre_norm = validar_nombre_completo(nombre_completo)
        validar_contrasena_robusta(contrasena, dni=dni_norm)

        usuarios = self._cargar_usuarios()
        if dni_norm in usuarios:
            raise ErrorValidacion(f"Ya existe un usuario registrado con DNI/NIE '{dni_norm}'.")

        self.gestor_claves.aprovisionar_nuevo_funcionario(
            dni_nuevo=dni_norm,
            nombre_nuevo=nombre_norm,
            password_nuevo=contrasena,
            k_master_activo=sesion_admin.claves_funcionario.k_master,
            ca_password=ca_password,
        )

        registro, _ = self._crear_registro_usuario(
            dni=dni_norm,
            nombre_completo=nombre_norm,
            rol="funcionario",
            contrasena=contrasena,
            es_admin=es_admin,
        )
        usuarios[dni_norm] = registro
        self._guardar_usuarios(usuarios)

        self.auditoria.registrar_evento(
            k_hmac=sesion_admin.claves_funcionario.k_hmac,
            actor_dni=sesion_admin.dni,
            actor_rol=sesion_admin.rol,
            accion="ALTA_FUNCIONARIO",
            objetivo_dni=dni_norm,
            detalles={"es_admin": es_admin},
        )
        _logger.info("Nuevo funcionario registrado y certificado | DNI: %s", dni_norm)
        return {
            "dni": dni_norm,
            "nombre_completo": nombre_norm,
            "rol": "funcionario",
            "es_admin": es_admin,
        }

    def iniciar_sesion(
        self,
        dni: str,
        contrasena: str,
        codigo_totp: Optional[str] = None,
    ) -> SesionUsuario:
        """
        Autentica un usuario verificando bloqueo, PBKDF2-HMAC-SHA256 en tiempo constante,
        opcionalmente 2FA TOTP (con anti-replay) y desbloquea las claves si es funcionario.
        """
        dni_norm = normalizar_y_validar_dni(dni)
        usuarios = self._cargar_usuarios()

        if dni_norm not in usuarios:
            GestorAutenticacionKDF.ejecutar_verificacion_simulada()
            raise ErrorAutenticacion("Credenciales inválidas.")

        usuario = usuarios[dni_norm]
        ahora = datetime.now(timezone.utc)

        # 1. Verificar bloqueo temporal por intentos fallidos
        bloqueado_hasta = usuario.get("bloqueado_hasta_utc")
        if bloqueado_hasta:
            fin_bloqueo = datetime.fromisoformat(bloqueado_hasta)
            if fin_bloqueo.tzinfo is None:
                fin_bloqueo = fin_bloqueo.replace(tzinfo=timezone.utc)
            if ahora < fin_bloqueo:
                segundos_restantes = int((fin_bloqueo - ahora).total_seconds())
                raise ErrorCuentaBloqueada(
                    f"Cuenta bloqueada temporalmente por seguridad. Reintente en {max(1, segundos_restantes)} s."
                )
            usuario["bloqueado_hasta_utc"] = None
            usuario["intentos_fallidos"] = 0

        # 2. Verificar contraseña con PBKDF2HMAC.verify()
        if not GestorAutenticacionKDF.verificar_contrasena(
            contrasena, usuario["password_hash"]
        ):
            self._registrar_fallo_login(usuarios, usuario, ahora)
            raise ErrorAutenticacion("Credenciales inválidas.")

        # 3. Derivar KEK personal en RAM (necesaria si tiene 2FA TOTP o desea activarlo)
        totp_kek_salt = base64.b64decode(usuario["totp_kek_salt_b64"], validate=True)
        kek_personal = GestorAutenticacionKDF.derivar_clave(
            contrasena=contrasena,
            salt=totp_kek_salt,
            iteraciones=GestorAutenticacionKDF.ITERACIONES_DEFECTO,
            longitud=32,
        )

        # 4. Verificar segundo factor TOTP si está habilitado
        if usuario.get("totp_habilitado"):
            if not codigo_totp:
                raise ErrorAutenticacion(
                    "Esta cuenta tiene 2FA TOTP activado: introduzca el código de 6 dígitos."
                )
            try:
                secreto_totp = CifradorAESGCM.descifrar(
                    clave=kek_personal,
                    paquete=usuario["totp_paquete_cifrado"],
                    datos_asociados_esperados=self._aad_totp(dni_norm),
                )
                _, step_usado = GestorTOTP.verificar_codigo(
                    secreto=secreto_totp,
                    codigo=codigo_totp,
                    ultimo_step_usado=usuario.get("ultimo_totp_step"),
                )
            except (ErrorSeguridadCifrado, ErrorAutenticacion) as exc:
                self._registrar_fallo_login(usuarios, usuario, ahora)
                raise ErrorAutenticacion(str(exc)) from exc

            usuario["ultimo_totp_step"] = step_usado

        # Resetear contador de fallos tras autenticación completa exitosa
        usuario["intentos_fallidos"] = 0
        usuario["bloqueado_hasta_utc"] = None
        self._guardar_usuarios(usuarios)

        # 5. Si es funcionario, desbloquear K_master, subclaves HKDF y clave privada ECDSA
        claves_func: Optional[ContextoClavesFuncionario] = None
        if usuario["rol"] == "funcionario":
            claves_func = self.gestor_claves.desbloquear_claves_funcionario(
                dni=dni_norm, password=contrasena
            )
            self.auditoria.registrar_evento(
                k_hmac=claves_func.k_hmac,
                actor_dni=dni_norm,
                actor_rol="funcionario",
                accion="LOGIN_FUNCIONARIO",
                objetivo_dni=dni_norm,
                detalles={"totp_usado": bool(usuario.get("totp_habilitado"))},
            )

        _logger.info(
            "Inicio de sesión exitoso | DNI: %s | Rol: %s | 2FA: %s",
            dni_norm,
            usuario["rol"],
            "SI" if usuario.get("totp_habilitado") else "NO",
        )
        return SesionUsuario(
            dni=dni_norm,
            nombre_completo=usuario["nombre_completo"],
            rol=usuario["rol"],
            es_admin=bool(usuario.get("es_admin", False)),
            iniciada_en_utc=ahora.isoformat(),
            claves_funcionario=claves_func,
            kek_personal=kek_personal,
        )

    def _registrar_fallo_login(
        self,
        usuarios: Dict[str, Dict[str, Any]],
        usuario: Dict[str, Any],
        ahora: datetime,
    ) -> None:
        intentos = int(usuario.get("intentos_fallidos", 0)) + 1
        usuario["intentos_fallidos"] = intentos
        if intentos >= self.MAX_INTENTOS_FALLIDOS:
            bloqueo_hasta = ahora + timedelta(minutes=self.MINUTOS_BLOQUEO)
            usuario["bloqueado_hasta_utc"] = bloqueo_hasta.isoformat()
            _logger.warning(
                "Cuenta bloqueada tras %d intentos fallidos | DNI: %s",
                intentos,
                usuario["dni"],
            )
        self._guardar_usuarios(usuarios)

    def activar_totp(self, sesion: SesionUsuario) -> Dict[str, str]:
        """
        Activa el 2FA TOTP para la sesión activa. El secreto CSPRNG de 256 bits
        se cifra con AES-256-GCM antes de almacenarse en users.json.
        """
        if not isinstance(sesion, SesionUsuario) or sesion.kek_personal is None:
            raise ErrorAutenticacion("Sesión inválida o sin contexto de claves para 2FA.")

        usuarios = self._cargar_usuarios()
        usuario = usuarios.get(sesion.dni)
        if not usuario:
            raise ErrorAutenticacion("Usuario no encontrado.")

        secreto = GestorTOTP.generar_secreto()
        paquete_totp = CifradorAESGCM.cifrar(
            clave=sesion.kek_personal,
            texto_plano=secreto,
            datos_asociados=self._aad_totp(sesion.dni),
        )
        usuario["totp_habilitado"] = True
        usuario["totp_paquete_cifrado"] = paquete_totp
        usuario["ultimo_totp_step"] = None
        self._guardar_usuarios(usuarios)

        if sesion.rol == "funcionario" and sesion.claves_funcionario is not None:
            self.auditoria.registrar_evento(
                k_hmac=sesion.claves_funcionario.k_hmac,
                actor_dni=sesion.dni,
                actor_rol=sesion.rol,
                accion="ACTIVAR_2FA_TOTP",
                objetivo_dni=sesion.dni,
                detalles={"algoritmo": GestorTOTP.ALGORITMO},
            )

        return {
            "algoritmo": GestorTOTP.ALGORITMO,
            "uri_otpauth": GestorTOTP.construir_uri_otpauth(secreto, sesion.dni),
            "codigo_actual_demo": GestorTOTP.generar_codigo(secreto),
        }

    def generar_codigo_totp_sesion(
        self, sesion: SesionUsuario, timestamp: Optional[int] = None
    ) -> str:
        """
        Solo para utilidades de verificación/demo: obtiene el código TOTP actual
        descifrando el secreto con la KEK de la sesión activa.
        """
        if not isinstance(sesion, SesionUsuario) or sesion.kek_personal is None:
            raise ErrorAutenticacion("Sesión inválida.")
        usuarios = self._cargar_usuarios()
        usuario = usuarios.get(sesion.dni)
        if not usuario or not usuario.get("totp_habilitado"):
            raise ErrorValidacion("El usuario no tiene 2FA TOTP activado.")
        secreto = CifradorAESGCM.descifrar(
            clave=sesion.kek_personal,
            paquete=usuario["totp_paquete_cifrado"],
            datos_asociados_esperados=self._aad_totp(sesion.dni),
        )
        return GestorTOTP.generar_codigo(secreto, timestamp=timestamp)

    def desactivar_totp(self, sesion: SesionUsuario, codigo_totp: str) -> None:
        """Desactiva 2FA TOTP tras verificar un código válido actual."""
        if not isinstance(sesion, SesionUsuario) or sesion.kek_personal is None:
            raise ErrorAutenticacion("Sesión inválida.")
        usuarios = self._cargar_usuarios()
        usuario = usuarios.get(sesion.dni)
        if not usuario or not usuario.get("totp_habilitado"):
            raise ErrorValidacion("El 2FA TOTP no está activado en esta cuenta.")

        secreto = CifradorAESGCM.descifrar(
            clave=sesion.kek_personal,
            paquete=usuario["totp_paquete_cifrado"],
            datos_asociados_esperados=self._aad_totp(sesion.dni),
        )
        GestorTOTP.verificar_codigo(
            secreto=secreto,
            codigo=codigo_totp,
            ultimo_step_usado=usuario.get("ultimo_totp_step"),
        )
        usuario["totp_habilitado"] = False
        usuario["totp_paquete_cifrado"] = None
        usuario["ultimo_totp_step"] = None
        self._guardar_usuarios(usuarios)

    def cambiar_contrasena(
        self,
        sesion: SesionUsuario,
        contrasena_actual: str,
        contrasena_nueva: str,
    ) -> None:
        """
        Rota la contraseña del usuario: regenera salt PBKDF2, re-cifra su secreto TOTP
        (si existe) y, si es funcionario, re-envuelve K_master y re-cifra PKCS#8.
        """
        if not isinstance(sesion, SesionUsuario) or sesion.kek_personal is None:
            raise ErrorAutenticacion("Debe tener una sesión activa para cambiar su contraseña.")

        usuarios = self._cargar_usuarios()
        usuario = usuarios.get(sesion.dni)
        if not usuario:
            raise ErrorAutenticacion("Usuario no encontrado.")

        if not GestorAutenticacionKDF.verificar_contrasena(
            contrasena_actual, usuario["password_hash"]
        ):
            raise ErrorAutenticacion("La contraseña actual es incorrecta.")

        validar_contrasena_robusta(contrasena_nueva, dni=sesion.dni)
        if contrasena_nueva == contrasena_actual:
            raise ErrorValidacion(
                "La nueva contraseña debe ser diferente a la contraseña actual."
            )

        # Recuperar secreto TOTP actual antes de rotar KEK
        secreto_totp: Optional[bytes] = None
        if usuario.get("totp_habilitado") and usuario.get("totp_paquete_cifrado"):
            secreto_totp = CifradorAESGCM.descifrar(
                clave=sesion.kek_personal,
                paquete=usuario["totp_paquete_cifrado"],
                datos_asociados_esperados=self._aad_totp(sesion.dni),
            )

        # Si es funcionario, re-envolver K_master y re-cifrar clave privada PKCS#8
        if sesion.rol == "funcionario":
            if (
                sesion.claves_funcionario is None
                or sesion.claves_funcionario.k_master is None
            ):
                raise ErrorGestionClaves("Falta contexto de claves del funcionario.")
            nueva_clave_priv = self.gestor_claves.rotar_contrasena_funcionario(
                dni=sesion.dni,
                password_actual=contrasena_actual,
                password_nueva=contrasena_nueva,
                k_master_activo=sesion.claves_funcionario.k_master,
            )
            sesion.claves_funcionario.clave_privada_ecdsa = nueva_clave_priv

        # Actualizar hash PBKDF2 y re-cifrar TOTP con nueva KEK
        nuevo_hash = GestorAutenticacionKDF.crear_hash_contrasena(contrasena_nueva)
        nuevo_totp_salt = GestorAutenticacionKDF.generar_salt()
        nueva_kek = GestorAutenticacionKDF.derivar_clave(
            contrasena=contrasena_nueva,
            salt=nuevo_totp_salt,
            iteraciones=GestorAutenticacionKDF.ITERACIONES_DEFECTO,
            longitud=32,
        )

        usuario["password_hash"] = nuevo_hash
        usuario["totp_kek_salt_b64"] = base64.b64encode(nuevo_totp_salt).decode("ascii")
        if secreto_totp is not None:
            usuario["totp_paquete_cifrado"] = CifradorAESGCM.cifrar(
                clave=nueva_kek,
                texto_plano=secreto_totp,
                datos_asociados=self._aad_totp(sesion.dni),
            )

        self._guardar_usuarios(usuarios)
        sesion.kek_personal = nueva_kek

        if sesion.rol == "funcionario" and sesion.claves_funcionario is not None:
            self.auditoria.registrar_evento(
                k_hmac=sesion.claves_funcionario.k_hmac,
                actor_dni=sesion.dni,
                actor_rol=sesion.rol,
                accion="ROTAR_CONTRASENA",
                objetivo_dni=sesion.dni,
                detalles={"re_envoltura_k_master": True, "re_cifrado_pkcs8": True},
            )
