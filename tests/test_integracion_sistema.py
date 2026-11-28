"""Pruebas de integración E2E (roles, RBAC, disco cifrado, ataques reales y demo)."""

import base64
from datetime import timedelta
import json
from pathlib import Path

import pytest

from src.demo import ejecutar_demo
from src.exceptions import (
    ErrorAutenticacion,
    ErrorAutorizacion,
    ErrorCuentaBloqueada,
    ErrorSeguridadCifrado,
    ErrorSeguridadFirma,
    ErrorSeguridadMAC,
)
from src.services.auth_service import ServicioAutenticacion


def test_flujo_completo_multifuncionario_y_confidencialidad_en_disco(entorno_sistema):
    e = entorno_sistema
    ciud_dni = "87654321X"
    ciud_pass = "Ciud1#Seguro!2026"
    func2_dni = "33333333P"
    func2_pass = "Func2#Seguro!2026"

    e.auth.registrar_ciudadano(ciud_dni, "Carlos Ruiz Perez", ciud_pass)
    e.auth.registrar_funcionario(
        sesion_admin=e.sesion_admin,
        dni=func2_dni,
        nombre_completo="Luis Torres Martin",
        contrasena=func2_pass,
        ca_password=e.ca_pass,
        es_admin=False,
    )

    sesion_func2 = e.auth.iniciar_sesion(func2_dni, func2_pass)
    delito_secreto = "Delito de estafa agravada reservado"
    e.expedientes.anadir_antecedente(
        sesion=e.sesion_admin,
        dni_ciudadano=ciud_dni,
        delito=delito_secreto,
        juzgado="Juzgado Penal 5 de Madrid",
        fecha_sentencia="2025-02-10",
        pena="18 meses de prision",
    )

    # Verificar que en disco NO existe texto plano ni k_master
    records_raw = e.repo.records_path.read_text(encoding="utf-8")
    keystore_raw = e.repo.keystore_path.read_text(encoding="utf-8")
    assert delito_secreto not in records_raw
    k_master_b64 = base64.b64encode(
        e.sesion_admin.claves_funcionario.k_master
    ).decode("ascii")
    assert k_master_b64 not in keystore_raw

    # El segundo funcionario puede descifrar el expediente con su propia K_master envuelta
    exp = e.expedientes.consultar_expediente(sesion_func2, ciud_dni)
    assert len(exp["antecedentes"]) == 1
    assert exp["antecedentes"][0]["delito"] == delito_secreto

    # El segundo funcionario emite certificado y cualquiera puede verificarlo
    cert_pkg, ruta_cert = e.certificados.emitir_certificado(sesion_func2, ciud_dni)
    informe = e.certificados.verificar_certificado_archivo(ruta_cert)
    assert informe["valido"] is True
    assert informe["tiene_antecedentes"] is True
    assert informe["emisor"]["dni"] == func2_dni
    sesion_func2.cerrar()


def test_rbac_impide_acceso_privilegiado_a_ciudadano(entorno_sistema):
    e = entorno_sistema
    e.auth.registrar_ciudadano("87654321X", "Carlos Ruiz Perez", "Ciud1#Seguro!2026")
    sesion_c = e.auth.iniciar_sesion("87654321X", "Ciud1#Seguro!2026")

    with pytest.raises(ErrorAutorizacion):
        e.expedientes.consultar_expediente(sesion_c, "87654321X")

    with pytest.raises(ErrorAutorizacion):
        e.expedientes.anadir_antecedente(
            sesion_c, "87654321X", "Delito", "Juzgado 1", "2025-01-01", "Multa"
        )

    with pytest.raises(ErrorAutorizacion):
        e.certificados.emitir_certificado(sesion_c, "87654321X")

    with pytest.raises(ErrorAutorizacion):
        e.auth.registrar_funcionario(
            sesion_c, "33333333P", "Intruso", "Intr#Pass!2026", e.ca_pass
        )
    sesion_c.cerrar()


def test_ataque_fuerza_bruta_y_2fa_totp_cifrado_en_disco(entorno_sistema):
    e = entorno_sistema
    dni = "22222222J"
    pwd = "Verif#Seguro!2026"
    e.auth.registrar_verificador(dni, "Entidad Auditora SA", pwd)

    # Activar 2FA TOTP y comprobar que el secreto está cifrado en users.json
    sesion = e.auth.iniciar_sesion(dni, pwd)
    e.auth.activar_totp(sesion)
    codigo = e.auth.generar_codigo_totp_sesion(sesion)
    sesion.cerrar()

    users_data = e.repo.leer_json(e.repo.users_path)
    assert users_data[dni]["totp_habilitado"] is True
    assert "secreto" not in json.dumps(users_data[dni]).lower()

    # Login sin código TOTP rechazado
    with pytest.raises(ErrorAutenticacion):
        e.auth.iniciar_sesion(dni, pwd)

    # Login con código correcto aceptado
    sesion_ok = e.auth.iniciar_sesion(dni, pwd, codigo_totp=codigo)
    sesion_ok.cerrar()

    # Replay del mismo código rechazado
    with pytest.raises(ErrorAutenticacion):
        e.auth.iniciar_sesion(dni, pwd, codigo_totp=codigo)

    # 5 intentos fallidos consecutivos bloquean la cuenta
    for _ in range(ServicioAutenticacion.MAX_INTENTOS_FALLIDOS):
        with pytest.raises(ErrorAutenticacion):
            e.auth.iniciar_sesion(dni, "ClaveErronea#2026")

    with pytest.raises(ErrorCuentaBloqueada):
        e.auth.iniciar_sesion(dni, pwd, codigo_totp=codigo)


def test_rotacion_contrasena_funcionario_y_ciudadano_con_totp(entorno_sistema):
    e = entorno_sistema
    nueva_pass_admin = "Adm1n#Rotada!2027"
    e.auth.activar_totp(e.sesion_admin)
    codigo_totp = e.auth.generar_codigo_totp_sesion(e.sesion_admin)

    e.auth.cambiar_contrasena(e.sesion_admin, e.admin_pass, nueva_pass_admin)
    e.sesion_admin.cerrar()

    # La contraseña anterior ya no funciona
    with pytest.raises(ErrorAutenticacion):
        e.auth.iniciar_sesion(e.admin_dni, e.admin_pass, codigo_totp=codigo_totp)

    # La nueva contraseña desbloquea correctamente PKCS#8, K_master y secreto TOTP
    sesion_rotada = e.auth.iniciar_sesion(
        e.admin_dni, nueva_pass_admin, codigo_totp=codigo_totp
    )
    assert sesion_rotada.claves_funcionario is not None
    assert sesion_rotada.claves_funcionario.k_db is not None
    sesion_rotada.cerrar()


def test_ataques_en_disco_record_swap_certificado_caducado_revocado_y_audit_log(
    entorno_sistema,
):
    e = entorno_sistema
    dni_limpio = "87654321X"
    dni_penal = "11111111H"
    e.auth.registrar_ciudadano(dni_limpio, "Carlos Ruiz Perez", "Ciud1#Seguro!2026")
    e.auth.registrar_ciudadano(dni_penal, "Marta Diaz Gomez", "Ciud2#Seguro!2026")

    e.expedientes.anadir_antecedente(
        e.sesion_admin,
        dni_penal,
        "Apropiacion indebida",
        "Juzgado Penal 1",
        "2024-03-20",
        "6 meses multa",
    )

    # 1. Ataque Record Swap real en criminal_records.json
    records = e.repo.leer_json(e.repo.records_path)
    records[dni_limpio] = dict(records[dni_penal], dni_titular=dni_limpio)
    e.repo.guardar_json_atomico(e.repo.records_path, records)

    with pytest.raises(ErrorSeguridadCifrado):
        e.expedientes.consultar_expediente(e.sesion_admin, dni_limpio)

    # Restaurar expediente limpio para continuar pruebas
    del records[dni_limpio]
    e.repo.guardar_json_atomico(e.repo.records_path, records)

    # 2. Certificado emitido, alterado en disco, caducado y revocado
    cert_pkg, ruta_cert = e.certificados.emitir_certificado(
        e.sesion_admin, dni_penal, dias_validez=30
    )

    # Alterar certificado en disco
    alterado = dict(cert_pkg)
    alterado["datos_certificado"] = dict(
        cert_pkg["datos_certificado"], declaracion="CARECE DE ANTECEDENTES PENALES"
    )
    ruta_tampered = e.base_dir / "exports" / "tampered.json"
    e.repo.guardar_json_atomico(ruta_tampered, alterado)
    with pytest.raises(ErrorSeguridadFirma):
        e.certificados.verificar_certificado_archivo(ruta_tampered)

    # Certificado caducado (momento_utc + 31 días)
    from datetime import datetime

    emision = datetime.fromisoformat(cert_pkg["datos_certificado"]["fecha_emision_utc"])
    with pytest.raises(ErrorSeguridadFirma):
        e.certificados.verificar_certificado_archivo(
            ruta_cert, momento_utc=emision + timedelta(days=31)
        )

    # Revocación de certificado
    e.certificados.revocar_certificado(
        e.sesion_admin,
        cert_pkg["datos_certificado"]["certificado_id"],
        "Emitido por error",
    )
    with pytest.raises(ErrorSeguridadFirma):
        e.certificados.verificar_certificado_archivo(ruta_cert)

    # 3. Manipulación de audit_log.json en disco -> sistema fail-closed rechaza seguir escribiendo
    log = e.repo.leer_json(e.repo.audit_log_path)
    log[-1]["accion"] = "ALTERADA"
    e.repo.guardar_json_atomico(e.repo.audit_log_path, log)
    with pytest.raises(ErrorSeguridadMAC):
        e.auditoria.registrar_evento(
            k_hmac=e.sesion_admin.claves_funcionario.k_hmac,
            actor_dni=e.admin_dni,
            actor_rol="funcionario",
            accion="OTRA_ACCION",
        )


def test_demo_sandbox_completa(tmp_path: Path):
    resultados = ejecutar_demo(tmp_path / "sandbox_demo")
    assert all(resultados.values())
    assert len(resultados) == 11


def test_cli_interactiva_flujo_completo(tmp_path: Path, monkeypatch, capsys):
    from src.main import AplicacionCLI

    entradas = iter(
        [
            "1",                          # Inicializar sistema
            "12345678Z",                  # Admin DNI
            "Ana Garcia Lopez",           # Admin nombre
            "Adm1n#Justicia!2026",        # Admin password
            "",                           # CA password reutilizada
            "6",                          # Emitir certificado
            "12345678Z",                  # Emitir sobre si mismo (ya registrado)
            "",                           # Sin ID de solicitud previo
            "9",                          # Verificar cadena auditoria
            "0",                          # Cerrar sesion admin
            "1",                          # Registrar usuario publico
            "ciudadano",                  # Rol ciudadano
            "87654321X",                  # DNI ciudadano
            "Carlos Ruiz Perez",          # Nombre ciudadano
            "Ciud1#Seguro!2026",          # Password ciudadano
            "2",                          # Iniciar sesion
            "87654321X",                  # DNI ciudadano
            "Ciud1#Seguro!2026",          # Password ciudadano
            "1",                          # Solicitar certificado
            "Contrato laboral",           # Motivo
            "0",                          # Cerrar sesion ciudadano
            "0",                          # Salir
        ]
    )
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(entradas))

    cli = AplicacionCLI(directorio_base=tmp_path)
    cli.ejecutar()

    salida = capsys.readouterr().out
    assert "[OK] Sistema inicializado." in salida
    assert "[OK] Certificado emitido y firmado" in salida
    assert "[OK] Cadena HMAC integra" in salida
    assert "[OK] Solicitud registrada con ID:" in salida
    assert "[OK] Saliendo del sistema de forma segura." in salida

