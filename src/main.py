"""
Interfaz de línea de comandos (CLI) interactiva del Sistema de Certificados de
Antecedentes Penales del Ministerio de Justicia.

Uso:
    python -m src.main
    python -m src.main --data-dir ./mi_entorno
"""

import argparse
import getpass
import logging
import sys
from pathlib import Path
from typing import Optional

from src.demo import ejecutar_demo
from src.exceptions import ErrorAplicacion
from src.logging_config import configurar_logging
from src.services.auditoria_service import ServicioAuditoria
from src.services.auth_service import ServicioAutenticacion, SesionUsuario
from src.services.certificados_service import ServicioCertificados
from src.services.expedientes_service import ServicioExpedientes
from src.services.gestor_claves import GestorClaves
from src.storage.repositorio import RepositorioArchivos


def _configurar_consola() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def _leer_texto(etiqueta: str, obligatorio: bool = True) -> str:
    while True:
        valor = input(etiqueta).strip()
        if valor or not obligatorio:
            return valor
        print("[ERROR] Este campo es obligatorio.")


def _leer_contrasena(etiqueta: str) -> str:
    if sys.stdin.isatty():
        return getpass.getpass(etiqueta)
    return input(etiqueta).rstrip("\r\n")


class AplicacionCLI:
    """Controlador principal de menús por rol del sistema."""

    def __init__(self, directorio_base: Optional[Path] = None) -> None:
        self.repo = RepositorioArchivos(directorio_base)
        self.gestor_claves = GestorClaves(self.repo)
        self.auditoria = ServicioAuditoria(self.repo)
        self.auth = ServicioAutenticacion(self.repo, self.gestor_claves, self.auditoria)
        self.expedientes = ServicioExpedientes(self.repo, self.auditoria)
        self.certificados = ServicioCertificados(
            self.repo, self.gestor_claves, self.auth, self.expedientes, self.auditoria
        )
        self.sesion: Optional[SesionUsuario] = None

    def ejecutar(self) -> None:
        print("=" * 72)
        print(" REGISTRO CENTRAL DE PENADOS - CERTIFICADO DE ANTECEDENTES PENALES")
        print(" Criptografia y Seguridad Informatica (AES-256-GCM | HMAC | ECDSA P-256)")
        print("=" * 72)

        while True:
            try:
                if self.sesion is None:
                    continuar = self._menu_sin_sesion()
                elif self.sesion.rol == "funcionario":
                    continuar = self._menu_funcionario()
                elif self.sesion.rol == "ciudadano":
                    continuar = self._menu_ciudadano()
                else:
                    continuar = self._menu_verificador()

                if not continuar:
                    if self.sesion is not None:
                        self.sesion.cerrar()
                        self.sesion = None
                    print("[OK] Saliendo del sistema de forma segura.")
                    break
            except ErrorAplicacion as exc:
                print(f"[ERROR] {exc}")
            except (KeyboardInterrupt, EOFError):
                if self.sesion is not None:
                    self.sesion.cerrar()
                    self.sesion = None
                print("\n[OK] Sesion cerrada por interrupcion del usuario.")
                break

    def _menu_sin_sesion(self) -> bool:
        inicializado = self.auth.sistema_inicializado()
        print("\n--- MENU PRINCIPAL (SIN SESION) ---")
        if not inicializado:
            print("1. Inicializar sistema (CA Raiz + Funcionario Administrador)")
            print("2. Ejecutar demostracion automatica (sandbox temporal)")
            print("0. Salir")
            opcion = _leer_texto("Seleccione una opcion: ")
            if opcion == "1":
                self._accion_inicializar()
            elif opcion == "2":
                ejecutar_demo()
            elif opcion == "0":
                return False
            else:
                print("[ERROR] Opcion no valida.")
            return True

        print("1. Registrar usuario (Ciudadano o Entidad Verificadora)")
        print("2. Iniciar sesion")
        print("3. Verificar certificado externo (acceso publico PKI + ECDSA)")
        print("4. Ejecutar demostracion automatica (sandbox temporal)")
        print("0. Salir")
        opcion = _leer_texto("Seleccione una opcion: ")
        if opcion == "1":
            self._accion_registro_publico()
        elif opcion == "2":
            self._accion_login()
        elif opcion == "3":
            self._accion_verificar_certificado()
        elif opcion == "4":
            ejecutar_demo()
        elif opcion == "0":
            return False
        else:
            print("[ERROR] Opcion no valida.")
        return True

    def _menu_funcionario(self) -> bool:
        assert self.sesion is not None
        etiqueta_admin = " [ADMIN]" if self.sesion.es_admin else ""
        print(
            f"\n--- MENU FUNCIONARIO{etiqueta_admin}: {self.sesion.nombre_completo} ({self.sesion.dni}) ---"
        )
        print("1. Registrar nuevo funcionario (solo Administrador)")
        print("2. Anadir antecedente penal cifrado (AES-256-GCM)")
        print("3. Consultar expediente penal descifrado")
        print("4. Cancelar antecedente penal")
        print("5. Listar solicitudes de ciudadanos")
        print("6. Emitir certificado firmado (ECDSA-SHA256 + X.509)")
        print("7. Revocar certificado emitido")
        print("8. Verificar certificado externo")
        print("9. Verificar cadena e inspeccionar auditoria (HMAC-SHA256)")
        print("10. Configurar 2FA TOTP")
        print("11. Cambiar mi contrasena")
        print("0. Cerrar sesion")

        opcion = _leer_texto("Seleccione una opcion: ")
        if opcion == "1":
            dni = _leer_texto("DNI/NIE del nuevo funcionario: ")
            nombre = _leer_texto("Nombre completo: ")
            pwd = _leer_contrasena("Contrasena robusta para el funcionario: ")
            ca_pwd = _leer_contrasena("Contrasena de la Autoridad Certificadora (CA): ")
            admin_flag = _leer_texto("Es administrador? (s/n): ", obligatorio=False).lower() == "s"
            res = self.auth.registrar_funcionario(
                self.sesion, dni, nombre, pwd, ca_pwd, es_admin=admin_flag
            )
            print(f"[OK] Funcionario dado de alta: {res['dni']} ({res['nombre_completo']})")
        elif opcion == "2":
            dni_c = _leer_texto("DNI/NIE del ciudadano: ")
            delito = _leer_texto("Descripcion del delito: ")
            juzgado = _leer_texto("Juzgado sentenciador: ")
            fecha = _leer_texto("Fecha de sentencia (YYYY-MM-DD): ")
            pena = _leer_texto("Pena impuesta: ")
            ant = self.expedientes.anadir_antecedente(
                self.sesion, dni_c, delito, juzgado, fecha, pena
            )
            print(f"[OK] Antecedente cifrado y registrado con ID: {ant['antecedente_id']}")
        elif opcion == "3":
            dni_c = _leer_texto("DNI/NIE del ciudadano: ")
            exp = self.expedientes.consultar_expediente(self.sesion, dni_c)
            print(f"\nExpediente de {exp['dni']} ({len(exp['antecedentes'])} registros):")
            for ant in exp["antecedentes"]:
                print(
                    f"  - [{ant['antecedente_id']}] {ant['estado']} | {ant['fecha_sentencia']} | "
                    f"{ant['delito']} | {ant['juzgado']} | Pena: {ant['pena']}"
                )
        elif opcion == "4":
            dni_c = _leer_texto("DNI/NIE del ciudadano: ")
            ant_id = _leer_texto("ID del antecedente a cancelar (ej. ANT-XXXX): ")
            ant = self.expedientes.cancelar_antecedente(self.sesion, dni_c, ant_id)
            print(f"[OK] Antecedente {ant['antecedente_id']} marcado como CANCELADO.")
        elif opcion == "5":
            solicitudes = self.certificados.listar_solicitudes(self.sesion)
            print(f"\nSolicitudes registradas ({len(solicitudes)}):")
            for sol in solicitudes:
                print(
                    f"  - [{sol['solicitud_id']}] {sol['estado']} | {sol['dni_ciudadano']} "
                    f"({sol['nombre_ciudadano']}) | Motivo: {sol['motivo']}"
                )
        elif opcion == "6":
            dni_c = _leer_texto("DNI/NIE del ciudadano titular: ")
            sol_id = _leer_texto("ID de solicitud (opcional, Enter para omitir): ", obligatorio=False)
            _, ruta = self.certificados.emitir_certificado(
                self.sesion, dni_c, solicitud_id=sol_id or None
            )
            print(f"[OK] Certificado emitido y firmado en: {ruta}")
        elif opcion == "7":
            cert_id = _leer_texto("ID del certificado a revocar (ej. CERT-...): ")
            motivo = _leer_texto("Motivo de la revocacion: ")
            self.certificados.revocar_certificado(self.sesion, cert_id, motivo)
            print(f"[OK] Certificado {cert_id} revocado.")
        elif opcion == "8":
            self._accion_verificar_certificado()
        elif opcion == "9":
            assert self.sesion.claves_funcionario is not None
            k_hmac = self.sesion.claves_funcionario.k_hmac
            assert k_hmac is not None
            resumen = self.auditoria.verificar_cadena_completa(k_hmac)
            print(f"[OK] Cadena HMAC integra | Total eventos: {resumen['total_eventos']}")
            eventos = self.auditoria.listar_eventos(k_hmac, limite=10)
            for ev in eventos:
                print(
                    f"  #{ev['seq']} [{ev['timestamp_utc']}] {ev['actor_dni']} -> "
                    f"{ev['accion']} (objetivo={ev['objetivo_dni']})"
                )
        elif opcion == "10":
            self._accion_configurar_totp()
        elif opcion == "11":
            self._accion_cambiar_contrasena()
        elif opcion == "0":
            self.sesion.cerrar()
            self.sesion = None
            print("[OK] Sesion de funcionario cerrada y claves limpiadas de memoria.")
        else:
            print("[ERROR] Opcion no valida.")
        return True

    def _menu_ciudadano(self) -> bool:
        assert self.sesion is not None
        print(f"\n--- MENU CIUDADANO: {self.sesion.nombre_completo} ({self.sesion.dni}) ---")
        print("1. Solicitar nuevo certificado de antecedentes penales")
        print("2. Ver mis solicitudes")
        print("3. Ver mis certificados emitidos")
        print("4. Verificar certificado externo")
        print("5. Configurar 2FA TOTP")
        print("6. Cambiar mi contrasena")
        print("0. Cerrar sesion")

        opcion = _leer_texto("Seleccione una opcion: ")
        if opcion == "1":
            motivo = _leer_texto("Motivo de la solicitud: ")
            sol = self.certificados.solicitar_certificado(self.sesion, motivo)
            print(f"[OK] Solicitud registrada con ID: {sol['solicitud_id']}")
        elif opcion == "2":
            sols = self.certificados.listar_solicitudes(self.sesion)
            for sol in sols:
                print(
                    f"  - [{sol['solicitud_id']}] {sol['estado']} | Motivo: {sol['motivo']} | "
                    f"Certificado: {sol.get('certificado_id') or '-'}"
                )
        elif opcion == "3":
            certs = self.certificados.listar_certificados_ciudadano(self.sesion)
            if not certs:
                print("[INFO] Aun no tiene certificados emitidos.")
            for c in certs:
                print(
                    f"  - {c['certificado_id']} | {c['declaracion']} | Archivo: {c['ruta']}"
                )
        elif opcion == "4":
            self._accion_verificar_certificado()
        elif opcion == "5":
            self._accion_configurar_totp()
        elif opcion == "6":
            self._accion_cambiar_contrasena()
        elif opcion == "0":
            self.sesion.cerrar()
            self.sesion = None
            print("[OK] Sesion cerrada.")
        else:
            print("[ERROR] Opcion no valida.")
        return True

    def _menu_verificador(self) -> bool:
        assert self.sesion is not None
        print(
            f"\n--- MENU ENTIDAD VERIFICADORA: {self.sesion.nombre_completo} ({self.sesion.dni}) ---"
        )
        print("1. Verificar certificado penal externo")
        print("2. Configurar 2FA TOTP")
        print("3. Cambiar mi contrasena")
        print("0. Cerrar sesion")

        opcion = _leer_texto("Seleccione una opcion: ")
        if opcion == "1":
            self._accion_verificar_certificado()
        elif opcion == "2":
            self._accion_configurar_totp()
        elif opcion == "3":
            self._accion_cambiar_contrasena()
        elif opcion == "0":
            self.sesion.cerrar()
            self.sesion = None
            print("[OK] Sesion cerrada.")
        else:
            print("[ERROR] Opcion no valida.")
        return True

    def _accion_inicializar(self) -> None:
        dni = _leer_texto("DNI/NIE del Funcionario Administrador: ")
        nombre = _leer_texto("Nombre completo del Administrador: ")
        pwd = _leer_contrasena("Contrasena robusta (>=12 chars, mayus, minus, digito, simbolo): ")
        ca_pwd = _leer_contrasena("Contrasena de la CA Raiz (Enter para reutilizar la misma): ")
        self.sesion = self.auth.inicializar_sistema(
            admin_dni=dni,
            admin_nombre=nombre,
            admin_password=pwd,
            ca_password=ca_pwd or None,
        )
        print(f"[OK] Sistema inicializado. Sesion iniciada como {self.sesion.dni}.")

    def _accion_registro_publico(self) -> None:
        rol = _leer_texto("Rol (ciudadano / verificador): ")
        dni = _leer_texto("DNI/NIE: ")
        nombre = _leer_texto("Nombre completo: ")
        pwd = _leer_contrasena("Contrasena robusta (>=12 chars, mayus, minus, digito, simbolo): ")
        res = self.auth.registrar_usuario_publico(dni, nombre, rol, pwd)
        print(f"[OK] Usuario registrado: {res['dni']} ({res['rol']})")

    def _accion_login(self) -> None:
        dni = _leer_texto("DNI/NIE: ")
        pwd = _leer_contrasena("Contrasena: ")
        usuario = self.auth.obtener_usuario(dni)
        codigo_totp = None
        if usuario and usuario.get("totp_habilitado"):
            codigo_totp = _leer_texto("Codigo 2FA TOTP (6 digitos): ")
        self.sesion = self.auth.iniciar_sesion(dni, pwd, codigo_totp=codigo_totp)
        print(f"[OK] Bienvenido/a {self.sesion.nombre_completo} (rol: {self.sesion.rol}).")

    def _accion_verificar_certificado(self) -> None:
        ruta_str = _leer_texto("Ruta del fichero JSON del certificado: ")
        informe = self.certificados.verificar_certificado_archivo(Path(ruta_str))
        print("\n[OK] CERTIFICADO AUTENTICO Y VIGENTE")
        print(f"  ID Certificado : {informe['certificado_id']}")
        print(f"  Titular        : {informe['titular']['nombre_completo']} ({informe['titular']['dni']})")
        print(f"  Emisor         : {informe['emisor']['nombre_completo']} ({informe['emisor']['dni']})")
        print(f"  Declaracion    : {informe['declaracion']}")
        print(f"  Caducidad UTC  : {informe['fecha_caducidad_utc']}")

    def _accion_configurar_totp(self) -> None:
        assert self.sesion is not None
        print("1. Activar 2FA TOTP | 2. Desactivar 2FA TOTP")
        sub = _leer_texto("Opcion: ")
        if sub == "1":
            info = self.auth.activar_totp(self.sesion)
            print("[OK] 2FA TOTP activado y secreto cifrado en users.json.")
            print(f"  URI otpauth: {info['uri_otpauth']}")
            print(f"  Codigo actual (verificacion): {info['codigo_actual_demo']}")
        elif sub == "2":
            codigo = _leer_texto("Introduzca codigo TOTP actual para confirmar: ")
            self.auth.desactivar_totp(self.sesion, codigo)
            print("[OK] 2FA TOTP desactivado.")

    def _accion_cambiar_contrasena(self) -> None:
        assert self.sesion is not None
        actual = _leer_contrasena("Contrasena actual: ")
        nueva = _leer_contrasena("Nueva contrasena robusta: ")
        self.auth.cambiar_contrasena(self.sesion, actual, nueva)
        print("[OK] Contrasena rotada y secretos re-cifrados correctamente.")


def main() -> None:
    _configurar_consola()
    configurar_logging(nivel=logging.INFO, mostrar_consola=True)
    parser = argparse.ArgumentParser(
        description="CLI del Sistema de Certificados de Antecedentes Penales."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Directorio de datos y claves (por defecto el directorio actual).",
    )
    args = parser.parse_args()
    app = AplicacionCLI(directorio_base=args.data_dir)
    app.ejecutar()


if __name__ == "__main__":
    main()
