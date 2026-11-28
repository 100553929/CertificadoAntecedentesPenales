"""
Script de demostración reproducible de pruebas positivas y ataques mitigados.

Ejecuta todo el ciclo de vida criptográfico del Registro Central de Penados en un
directorio aislado (por defecto un directorio temporal que se limpia automáticamente
al finalizar, sin dejar secretos ni archivos residuales en el workspace).

Uso:
    python -m src.demo
    python -m src.demo --output-dir ./demo_salida
"""

import argparse
import base64
import copy
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from src.crypto.autenticacion_kdf import GestorTOTP
from src.crypto.cifrado_aead import CifradorAESGCM
from src.crypto.firma_digital import FirmaDigitalECDSA
from src.crypto.pki_x509 import AutoridadCertificadoraPKI
from src.exceptions import (
    ErrorAutenticacion,
    ErrorCuentaBloqueada,
    ErrorSeguridadCifrado,
    ErrorSeguridadFirma,
    ErrorSeguridadMAC,
    ErrorSeguridadPKI,
)
from src.logging_config import configurar_logging
from src.services.auditoria_service import ServicioAuditoria
from src.services.auth_service import ServicioAutenticacion
from src.services.certificados_service import ServicioCertificados
from src.services.expedientes_service import ServicioExpedientes
from src.services.gestor_claves import GestorClaves
from src.storage.repositorio import RepositorioArchivos
from src.validadores import serializar_json_canonico


def _configurar_salida_utf8() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def _cabecera(titulo: str) -> None:
    print("\n" + "=" * 78)
    print(f" {titulo}")
    print("=" * 78)


def ejecutar_demo(directorio_base: Optional[Path] = None) -> Dict[str, Any]:
    """
    Ejecuta la batería completa de demostración positiva y negativa.
    Si `directorio_base` es None, trabaja en un directorio temporal auto-limpiable.
    """
    _configurar_salida_utf8()
    configurar_logging(mostrar_consola=True)

    if directorio_base is None:
        with tempfile.TemporaryDirectory(prefix="demo_penales_") as tmp:
            return _ejecutar_escenarios(Path(tmp))
    return _ejecutar_escenarios(Path(directorio_base))


def _ejecutar_escenarios(base_dir: Path) -> Dict[str, Any]:
    repo = RepositorioArchivos(base_dir)
    gestor_claves = GestorClaves(repo)
    auditoria = ServicioAuditoria(repo)
    auth = ServicioAutenticacion(repo, gestor_claves, auditoria)
    expedientes = ServicioExpedientes(repo, auditoria)
    certificados = ServicioCertificados(
        repo, gestor_claves, auth, expedientes, auditoria
    )

    resultados: Dict[str, bool] = {}

    # Credenciales sintéticas exclusivas de demostración en sandbox
    admin_dni = "12345678Z"
    admin_pass = "Adm1n#Justicia!2026"
    ca_pass = "CaRaiz#Segura!2026"

    func2_dni = "33333333P"
    func2_pass = "Func2#Penales!2026"

    ciud_limpio_dni = "87654321X"
    ciud_limpio_pass = "Ciud1#Limpio!2026"

    ciud_penal_dni = "11111111H"
    ciud_penal_pass = "Ciud2#Penal!2026"

    verif_dni = "22222222J"
    verif_pass = "Verif#Entidad!2026"

    # 1. Inicialización
    _cabecera("1. INICIALIZACION DE CA RAIZ PKI Y KEYSTORE CIFRADO")
    sesion_admin = auth.inicializar_sistema(
        admin_dni=admin_dni,
        admin_nombre="Ana Garcia Lopez",
        admin_password=admin_pass,
        ca_password=ca_pass,
    )
    print(f"[OK] Sistema inicializado. Funcionario Admin: {sesion_admin.dni}")
    resultados["inicializacion"] = True

    # 2. Registro de roles y segundo funcionario
    _cabecera("2. REGISTRO DE ROLES Y APROVISIONAMIENTO DE SEGUNDO FUNCIONARIO")
    auth.registrar_ciudadano(ciud_limpio_dni, "Carlos Ruiz Perez", ciud_limpio_pass)
    auth.registrar_ciudadano(ciud_penal_dni, "Marta Diaz Gomez", ciud_penal_pass)
    auth.registrar_verificador(verif_dni, "Empresa Verificadora SA", verif_pass)
    auth.registrar_funcionario(
        sesion_admin=sesion_admin,
        dni=func2_dni,
        nombre_completo="Luis Torres Martin",
        contrasena=func2_pass,
        ca_password=ca_pass,
        es_admin=False,
    )
    sesion_func2 = auth.iniciar_sesion(func2_dni, func2_pass)
    print(f"[OK] Segundo funcionario autenticado y desbloqueado: {sesion_func2.dni}")
    resultados["multi_rol_y_envelope"] = True

    # 3. 2FA TOTP (positivo + código inválido + anti-replay)
    _cabecera("3. AUTENTICACION MULTIFACTOR (2FA TOTP) Y PROTECCION ANTI-REPLAY")
    sesion_c1 = auth.iniciar_sesion(ciud_limpio_dni, ciud_limpio_pass)
    info_totp = auth.activar_totp(sesion_c1)
    codigo_totp = auth.generar_codigo_totp_sesion(sesion_c1)
    sesion_c1.cerrar()

    try:
        auth.iniciar_sesion(ciud_limpio_dni, ciud_limpio_pass, codigo_totp="000000")
        raise AssertionError("Debia rechazar codigo TOTP erroneo")
    except ErrorAutenticacion as exc:
        print(f"[BLOQUEADO] Codigo TOTP erroneo rechazado: {exc}")

    sesion_c1_2fa = auth.iniciar_sesion(
        ciud_limpio_dni, ciud_limpio_pass, codigo_totp=codigo_totp
    )
    print(f"[OK] Login 2FA TOTP exitoso ({info_totp['algoritmo']})")

    try:
        auth.iniciar_sesion(ciud_limpio_dni, ciud_limpio_pass, codigo_totp=codigo_totp)
        raise AssertionError("Debia bloquear reutilizacion de codigo TOTP")
    except ErrorAutenticacion as exc:
        print(f"[BLOQUEADO] Ataque de repeticion (replay) TOTP bloqueado: {exc}")
    resultados["totp_y_antireplay"] = True

    # 4. Cifrado AES-256-GCM y ataque de manipulación de 1 byte
    _cabecera("4. CIFRADO AES-256-GCM DE EXPEDIENTES Y ATAQUE DE MANIPULACION (1 BYTE)")
    expedientes.anadir_antecedente(
        sesion=sesion_func2,
        dni_ciudadano=ciud_penal_dni,
        delito="Falsedad documental en documento mercantil",
        juzgado="Juzgado de lo Penal n. 3 de Madrid",
        fecha_sentencia="2024-06-15",
        pena="12 meses de multa",
    )
    exp_ok = expedientes.consultar_expediente(sesion_admin, ciud_penal_dni)
    print(
        f"[OK] Expediente descifrado por otro funcionario autorizado: "
        f"{len(exp_ok['antecedentes'])} antecedente(s)"
    )

    # Manipular 1 byte del ciphertext en disco
    indice_original = repo.leer_json(repo.records_path)
    indice_corrupto = copy.deepcopy(indice_original)
    cifrado_bytes = bytearray(
        base64.b64decode(indice_corrupto[ciud_penal_dni]["paquete_cifrado"]["texto_cifrado_b64"])
    )
    cifrado_bytes[0] ^= 0x01
    indice_corrupto[ciud_penal_dni]["paquete_cifrado"]["texto_cifrado_b64"] = (
        base64.b64encode(bytes(cifrado_bytes)).decode("ascii")
    )
    try:
        CifradorAESGCM.descifrar_json(
            clave=sesion_admin.claves_funcionario.k_db,
            paquete=indice_corrupto[ciud_penal_dni]["paquete_cifrado"],
            datos_asociados_esperados=expedientes.aad_expediente(ciud_penal_dni),
        )
        raise AssertionError("Debia rechazar ciphertext modificado")
    except ErrorSeguridadCifrado as exc:
        print(f"[BLOQUEADO] Modificacion de 1 byte en AES-GCM detectada: {exc}")
    resultados["aead_tamper"] = True

    # 5. Ataque Record Swap (sustitución de AAD)
    _cabecera("5. ATAQUE RECORD SWAP (INTERCAMBIO DE EXPEDIENTE ENTRE DNIs)")
    try:
        CifradorAESGCM.descifrar_json(
            clave=sesion_admin.claves_funcionario.k_db,
            paquete=indice_original[ciud_penal_dni]["paquete_cifrado"],
            datos_asociados_esperados=expedientes.aad_expediente(ciud_limpio_dni),
        )
        raise AssertionError("Debia rechazar AAD no coincidente")
    except ErrorSeguridadCifrado as exc:
        print(f"[BLOQUEADO] Sustitucion de expediente a otro DNI rechazada por AAD: {exc}")
    resultados["record_swap_aad"] = True

    # 6. Solicitud, emisión firmada ECDSA + verificación + esquema aleatorio
    _cabecera("6. EMISION DE CERTIFICADOS ECDSA-SHA256, VERIFICACION PKI Y ESQUEMA ALEATORIO")
    sol = certificados.solicitar_certificado(sesion_c1_2fa, "Oferta empleo publico")
    cert_limpio, ruta_limpio = certificados.emitir_certificado(
        sesion_admin, ciud_limpio_dni, solicitud_id=sol["solicitud_id"]
    )
    cert_penal, ruta_penal = certificados.emitir_certificado(
        sesion_func2, ciud_penal_dni
    )

    verif_ok = certificados.verificar_certificado_archivo(ruta_limpio)
    print(
        f"[OK] Certificado {verif_ok['certificado_id']} verificado por Entidad Verificadora | "
        f"Declaracion: {verif_ok['declaracion']}"
    )

    # Demostración de esquema aleatorio ECDSA: firmar 2 veces el mismo payload -> (r,s) distintos
    payload_test = serializar_json_canonico(cert_limpio["datos_certificado"])
    f1 = FirmaDigitalECDSA.firmar(sesion_admin.claves_funcionario.clave_privada_ecdsa, payload_test)
    f2 = FirmaDigitalECDSA.firmar(sesion_admin.claves_funcionario.clave_privada_ecdsa, payload_test)
    assert f1["componentes_rs"] != f2["componentes_rs"]
    print("[OK] Propiedad aleatoria ECDSA confirmada: dos firmas del mismo JSON tienen (r, s) distintos")
    resultados["firma_y_aleatoriedad"] = True

    # 7. Ataque: alterar 1 carácter del certificado firmado
    _cabecera("7. ATAQUE DE ALTERACION DE CERTIFICADO FIRMADO (ECDSA)")
    cert_alterado = copy.deepcopy(cert_penal)
    cert_alterado["datos_certificado"]["declaracion"] = "CARECE DE ANTECEDENTES PENALES"
    cert_alterado["datos_certificado"]["tiene_antecedentes"] = False
    cert_alterado["datos_certificado"]["antecedentes"] = []
    try:
        certificados.verificar_certificado_dict(cert_alterado)
        raise AssertionError("Debia rechazar certificado manipulado")
    except ErrorSeguridadFirma as exc:
        print(f"[BLOQUEADO] Manipulacion de certificado rechazada: {exc}")
    resultados["firma_alterada"] = True

    # 8. Ataque: suplantación con CA falsa
    _cabecera("8. ATAQUE DE SUPLANTACION CON CA FRAUDULENTA (PKI X.509)")
    priv_ca_falsa, _ = FirmaDigitalECDSA.generar_par_claves()
    cert_ca_falsa = AutoridadCertificadoraPKI.crear_certificado_ca_raiz(
        priv_ca_falsa, nombre_comun="CA Fraudulenta"
    )
    priv_func_falso, pub_func_falso = FirmaDigitalECDSA.generar_par_claves()
    cert_func_falso = AutoridadCertificadoraPKI.emitir_certificado_funcionario(
        pub_func_falso, admin_dni, "Impostor", cert_ca_falsa, priv_ca_falsa
    )
    cert_suplantado = copy.deepcopy(cert_limpio)
    cert_suplantado["firma_digital"] = FirmaDigitalECDSA.firmar(
        priv_func_falso, serializar_json_canonico(cert_suplantado["datos_certificado"])
    )
    cert_suplantado["certificado_emisor_pem"] = (
        AutoridadCertificadoraPKI.exportar_certificado_pem(cert_func_falso).decode("ascii")
    )
    try:
        certificados.verificar_certificado_dict(cert_suplantado)
        raise AssertionError("Debia rechazar certificado emitido por CA falsa")
    except ErrorSeguridadPKI as exc:
        print(f"[BLOQUEADO] Suplantacion PKI rechazada: {exc}")
    resultados["suplantacion_pki"] = True

    # 9. Revocación de certificado
    _cabecera("9. REVOCACION DE CERTIFICADO Y RECHAZO EN VERIFICACION")
    certificados.revocar_certificado(
        sesion_admin, cert_penal["datos_certificado"]["certificado_id"], "Error material"
    )
    try:
        certificados.verificar_certificado_archivo(ruta_penal)
        raise AssertionError("Debia rechazar certificado revocado")
    except ErrorSeguridadFirma as exc:
        print(f"[BLOQUEADO] Certificado revocado rechazado correctamente: {exc}")
    resultados["revocacion"] = True

    # 10. Auditoría HMAC-SHA256 y ataque al log
    _cabecera("10. AUDITORIA ENCADENADA HMAC-SHA256 Y DETECCION DE MANIPULACION/TRUNCADO")
    estado_audit = auditoria.verificar_cadena_completa(sesion_admin.claves_funcionario.k_hmac)
    print(f"[OK] Cadena de auditoria integra: {estado_audit['total_eventos']} eventos verificados")

    log_original = repo.leer_json(repo.audit_log_path)
    log_tampered = copy.deepcopy(log_original)
    log_tampered[0]["accion"] = "ACCION_FALSA"
    repo.guardar_json_atomico(repo.audit_log_path, log_tampered)
    try:
        auditoria.verificar_cadena_completa(sesion_admin.claves_funcionario.k_hmac)
        raise AssertionError("Debia detectar modificacion de entrada del log")
    except ErrorSeguridadMAC as exc:
        print(f"[BLOQUEADO] Modificacion de evento en audit_log rechazada: {exc}")

    # Truncamiento de la última entrada
    repo.guardar_json_atomico(repo.audit_log_path, log_original[:-1])
    try:
        auditoria.verificar_cadena_completa(sesion_admin.claves_funcionario.k_hmac)
        raise AssertionError("Debia detectar truncamiento del log")
    except ErrorSeguridadMAC as exc:
        print(f"[BLOQUEADO] Truncamiento de cola en audit_log detectado por ancla: {exc}")
    repo.guardar_json_atomico(repo.audit_log_path, log_original)
    resultados["hmac_auditoria"] = True

    # 11. Fuerza bruta / Bloqueo de cuenta
    _cabecera("11. BLOQUEO TEMPORAL POR FUERZA BRUTA (5 INTENTOS FALLIDOS)")
    for intento in range(1, ServicioAutenticacion.MAX_INTENTOS_FALLIDOS + 1):
        try:
            auth.iniciar_sesion(verif_dni, "ContrasenaIncorrecta#1")
        except ErrorAutenticacion:
            print(f"[INFO] Intento fallido {intento}/{ServicioAutenticacion.MAX_INTENTOS_FALLIDOS} rechazado")
    try:
        auth.iniciar_sesion(verif_dni, verif_pass)
        raise AssertionError("Debia bloquear la cuenta")
    except ErrorCuentaBloqueada as exc:
        print(f"[BLOQUEADO] Cuenta bloqueada temporalmente: {exc}")
    resultados["bloqueo_fuerza_bruta"] = True

    sesion_c1_2fa.cerrar()
    sesion_func2.cerrar()
    sesion_admin.cerrar()

    _cabecera("RESUMEN FINAL DE LA DEMOSTRACION")
    print(f"[OK] Pruebas ejecutadas correctamente: {len(resultados)}/{len(resultados)}")
    return resultados


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Demostracion completa de pruebas positivas y ataques mitigados."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directorio opcional donde persistir los artefactos de la demo (por defecto temporal).",
    )
    args = parser.parse_args()
    ejecutar_demo(args.output_dir)


if __name__ == "__main__":
    main()
