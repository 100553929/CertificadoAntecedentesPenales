"""Pruebas unitarias positivas y negativas de firma digital ECDSA P-256 y PKI X.509."""

import base64
from datetime import datetime, timedelta, timezone

import pytest

from src.crypto.firma_digital import FirmaDigitalECDSA
from src.crypto.pki_x509 import AutoridadCertificadoraPKI
from src.exceptions import ErrorSeguridadFirma, ErrorSeguridadPKI


def test_ecdsa_firma_aleatoria_y_verificacion_positiva():
    priv, pub = FirmaDigitalECDSA.generar_par_claves()
    datos = b'{"certificado":"CERT-001","titular":"87654321X"}'

    firma1 = FirmaDigitalECDSA.firmar(priv, datos)
    firma2 = FirmaDigitalECDSA.firmar(priv, datos)

    assert firma1["algoritmo"] == "ECDSA-SHA256"
    assert firma1["longitud_clave_bits"] == 256
    # Esquema aleatorio: dos firmas del mismo mensaje tienen distinto (r, s)
    assert firma1["componentes_rs"] != firma2["componentes_rs"]

    assert FirmaDigitalECDSA.verificar(pub, datos, firma1["firma_b64"]) is True
    assert FirmaDigitalECDSA.verificar(pub, datos, firma2["firma_b64"]) is True


def test_ecdsa_rechaza_datos_alterados_firma_alterada_y_clave_ajena():
    priv, pub = FirmaDigitalECDSA.generar_par_claves()
    _, pub_ajena = FirmaDigitalECDSA.generar_par_claves()
    datos = b"CERTIFICADO_CON_ANTECEDENTES"
    paquete = FirmaDigitalECDSA.firmar(priv, datos)

    # Mensaje modificado en 1 byte
    with pytest.raises(ErrorSeguridadFirma):
        FirmaDigitalECDSA.verificar(
            pub, b"CERTIFICADO_SIN_ANTECEDENTES", paquete["firma_b64"]
        )

    # Firma alterada en 1 byte
    firma_raw = bytearray(base64.b64decode(paquete["firma_b64"]))
    firma_raw[-1] ^= 0x01
    firma_tampered = base64.b64encode(bytes(firma_raw)).decode("ascii")
    with pytest.raises(ErrorSeguridadFirma):
        FirmaDigitalECDSA.verificar(pub, datos, firma_tampered)

    # Clave pública distinta
    with pytest.raises(ErrorSeguridadFirma):
        FirmaDigitalECDSA.verificar(pub_ajena, datos, paquete["firma_b64"])


def test_pkcs8_proteccion_clave_privada_con_contrasena():
    priv, pub = FirmaDigitalECDSA.generar_par_claves()
    pem_cifrado = FirmaDigitalECDSA.guardar_clave_privada_protegida(
        priv, "ClavePrivada#2026!"
    )
    assert b"ENCRYPTED PRIVATE KEY" in pem_cifrado

    recuperada = FirmaDigitalECDSA.cargar_clave_privada_protegida(
        pem_cifrado, "ClavePrivada#2026!"
    )
    firma = FirmaDigitalECDSA.firmar(recuperada, b"prueba-pkcs8")
    assert FirmaDigitalECDSA.verificar(pub, b"prueba-pkcs8", firma["firma_b64"]) is True

    with pytest.raises(ErrorSeguridadFirma):
        FirmaDigitalECDSA.cargar_clave_privada_protegida(pem_cifrado, "ContrasenaMala#1")


def test_pki_x509_cadena_valida_y_ataques_rechazados():
    priv_ca, _ = FirmaDigitalECDSA.generar_par_claves()
    cert_ca = AutoridadCertificadoraPKI.crear_certificado_ca_raiz(priv_ca, dias_validez=3650)

    priv_func, pub_func = FirmaDigitalECDSA.generar_par_claves()
    cert_func = AutoridadCertificadoraPKI.emitir_certificado_funcionario(
        clave_publica_func=pub_func,
        dni_func="12345678Z",
        nombre_func="Ana Garcia",
        cert_ca=cert_ca,
        clave_privada_ca=priv_ca,
        dias_validez=365,
    )

    pub_verificada = AutoridadCertificadoraPKI.verificar_certificado_funcionario(
        cert_func=cert_func, cert_ca=cert_ca, dni_esperado="12345678Z"
    )
    assert (
        FirmaDigitalECDSA.exportar_clave_publica_pem(pub_verificada)
        == FirmaDigitalECDSA.exportar_clave_publica_pem(pub_func)
    )

    # 1. DNI esperado no coincide
    with pytest.raises(ErrorSeguridadPKI):
        AutoridadCertificadoraPKI.verificar_certificado_funcionario(
            cert_func=cert_func, cert_ca=cert_ca, dni_esperado="87654321X"
        )

    # 2. Certificado emitido por una CA falsa no confiable
    priv_ca_falsa, _ = FirmaDigitalECDSA.generar_par_claves()
    cert_ca_falsa = AutoridadCertificadoraPKI.crear_certificado_ca_raiz(priv_ca_falsa)
    cert_impostor = AutoridadCertificadoraPKI.emitir_certificado_funcionario(
        pub_func, "12345678Z", "Impostor", cert_ca_falsa, priv_ca_falsa
    )
    with pytest.raises(ErrorSeguridadPKI):
        AutoridadCertificadoraPKI.verificar_certificado_funcionario(
            cert_func=cert_impostor, cert_ca=cert_ca, dni_esperado="12345678Z"
        )

    # 3. Certificado de funcionario caducado
    fecha_futura = datetime.now(timezone.utc) + timedelta(days=400)
    with pytest.raises(ErrorSeguridadPKI):
        AutoridadCertificadoraPKI.verificar_certificado_funcionario(
            cert_func=cert_func,
            cert_ca=cert_ca,
            dni_esperado="12345678Z",
            momento_utc=fecha_futura,
        )

    # 4. Rechazar uso indebido del propio certificado CA como certificado de funcionario
    with pytest.raises(ErrorSeguridadPKI):
        AutoridadCertificadoraPKI.verificar_certificado_funcionario(
            cert_func=cert_ca, cert_ca=cert_ca
        )
