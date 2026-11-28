"""Pruebas unitarias positivas y negativas de autenticación, KDF, validadores y 2FA TOTP."""

import base64

import pytest

from src.crypto.autenticacion_kdf import GestorAutenticacionKDF, GestorTOTP
from src.exceptions import ErrorAutenticacion, ErrorValidacion
from src.validadores import normalizar_y_validar_dni, validar_contrasena_robusta


def test_pbkdf2_salt_unico_y_verificacion_positiva():
    pwd = "Clave#Robusta!2026"
    reg1 = GestorAutenticacionKDF.crear_hash_contrasena(pwd)
    reg2 = GestorAutenticacionKDF.crear_hash_contrasena(pwd)

    assert reg1["algoritmo"] == "PBKDF2-HMAC-SHA256"
    assert reg1["iteraciones"] >= 600_000
    assert len(base64.b64decode(reg1["salt_b64"])) == 16
    assert reg1["salt_b64"] != reg2["salt_b64"]
    assert reg1["hash_b64"] != reg2["hash_b64"]

    assert GestorAutenticacionKDF.verificar_contrasena(pwd, reg1) is True
    assert GestorAutenticacionKDF.verificar_contrasena(pwd, reg2) is True


def test_pbkdf2_rechaza_contrasena_incorrecta_y_parametros_inseguros():
    reg = GestorAutenticacionKDF.crear_hash_contrasena("Clave#Robusta!2026")
    assert GestorAutenticacionKDF.verificar_contrasena("Clave#Incorrecta!2026", reg) is False
    assert GestorAutenticacionKDF.verificar_contrasena("", reg) is False

    reg_debil = dict(reg, iteraciones=1000)
    assert GestorAutenticacionKDF.verificar_contrasena("Clave#Robusta!2026", reg_debil) is False

    with pytest.raises(ErrorValidacion):
        GestorAutenticacionKDF.derivar_clave("Clave#Robusta!2026", b"corto", iteraciones=600_000)
    with pytest.raises(ErrorValidacion):
        GestorAutenticacionKDF.derivar_clave("Clave#Robusta!2026", b"0" * 16, iteraciones=5000)


def test_hkdf_separacion_criptografica_de_subclaves():
    k_master = b"\x11" * 32
    salt = b"\x22" * 16
    k_db = GestorAutenticacionKDF.derivar_subclave_hkdf(k_master, salt, b"ctx:db")
    k_hmac = GestorAutenticacionKDF.derivar_subclave_hkdf(k_master, salt, b"ctx:hmac")
    k_totp = GestorAutenticacionKDF.derivar_subclave_hkdf(k_master, salt, b"ctx:totp")

    assert len(k_db) == len(k_hmac) == len(k_totp) == 32
    assert len({k_db, k_hmac, k_totp}) == 3


def test_validacion_dni_nie_espanol():
    assert normalizar_y_validar_dni(" 12345678-z ") == "12345678Z"
    assert normalizar_y_validar_dni("x1234567l") == "X1234567L"

    for invalido in ("", "12345678A", "1234Z", "X1234567Z", "ABCDEFGHZ"):
        with pytest.raises(ErrorValidacion):
            normalizar_y_validar_dni(invalido)


def test_politica_contrasena_robusta():
    validar_contrasena_robusta("Fuerte#Justicia!99", dni="12345678Z")

    contrasenas_invalidas = [
        "Corta#1a",                # < 12 caracteres
        "todominusculas#1234",     # sin mayúscula
        "TODOMAYUSCULAS#1234",     # sin minúscula
        "SinDigitos#Robust!",      # sin dígitos
        "SinSimbolos12345Aa",      # sin símbolos
        " ConEspacio#1234Aa",      # espacio inicial
        "Password#123456Aa",       # patrón débil
        "MiClave#12345678Z!",      # contiene DNI
    ]
    for mala in contrasenas_invalidas:
        with pytest.raises(ErrorValidacion):
            validar_contrasena_robusta(mala, dni="12345678Z")


def test_totp_valido_invalido_y_proteccion_antireplay():
    secreto = GestorTOTP.generar_secreto()
    assert len(secreto) == 32

    ts = 1_760_000_000
    codigo = GestorTOTP.generar_codigo(secreto, timestamp=ts)
    assert len(codigo) == 6 and codigo.isdigit()

    ok, step = GestorTOTP.verificar_codigo(secreto, codigo, timestamp=ts)
    assert ok is True
    assert step == ts // 30

    # Código incorrecto rechazado
    codigo_erroneo = "000000" if codigo != "000000" else "999999"
    with pytest.raises(ErrorAutenticacion):
        GestorTOTP.verificar_codigo(secreto, codigo_erroneo, timestamp=ts)

    # Ataque de repetición (replay) en el mismo step rechazado
    with pytest.raises(ErrorAutenticacion):
        GestorTOTP.verificar_codigo(
            secreto, codigo, timestamp=ts, ultimo_step_usado=step
        )

    # Siguiente intervalo sí vuelve a ser aceptado
    ts_siguiente = ts + 30
    codigo_siguiente = GestorTOTP.generar_codigo(secreto, timestamp=ts_siguiente)
    ok2, step2 = GestorTOTP.verificar_codigo(
        secreto, codigo_siguiente, timestamp=ts_siguiente, ultimo_step_usado=step
    )
    assert ok2 is True and step2 == step + 1
