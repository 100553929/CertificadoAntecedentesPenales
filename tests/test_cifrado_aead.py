"""Pruebas unitarias positivas y negativas de cifrado simétrico autenticado AES-256-GCM."""

import base64

import pytest

from src.crypto.cifrado_aead import CifradorAESGCM
from src.exceptions import ErrorSeguridadCifrado


def test_cifrado_y_descifrado_aes_gcm_con_aad():
    clave = CifradorAESGCM.generar_clave()
    assert len(clave) == 32

    datos = {"dni": "87654321X", "delito": "Ninguno", "observaciones": "España"}
    aad = b"EXPEDIENTE_PENAL|v1|87654321X"

    paquete = CifradorAESGCM.cifrar_json(clave, datos, datos_asociados=aad)
    assert paquete["algoritmo"] == "AES-256-GCM"
    assert len(base64.b64decode(paquete["nonce_b64"])) == 12
    assert len(base64.b64decode(paquete["tag_b64"])) == 16
    assert paquete["tiene_aad"] is True

    recuperado = CifradorAESGCM.descifrar_json(clave, paquete, datos_asociados_esperados=aad)
    assert recuperado == datos


def test_nonces_unicos_por_operacion():
    clave = CifradorAESGCM.generar_clave()
    nonces = set()
    for _ in range(100):
        paquete = CifradorAESGCM.cifrar(clave, b"expediente-prueba", datos_asociados=b"DNI")
        nonces.add(paquete["nonce_b64"])
    assert len(nonces) == 100


def _voltear_primer_byte(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_rechaza_modificacion_de_1_byte_en_ciphertext_tag_o_nonce():
    clave = CifradorAESGCM.generar_clave()
    aad = b"87654321X"
    paquete = CifradorAESGCM.cifrar(clave, b"datos muy confidenciales", datos_asociados=aad)

    for campo in ("texto_cifrado_b64", "tag_b64", "nonce_b64"):
        manipulado = dict(paquete)
        manipulado[campo] = _voltear_primer_byte(paquete[campo])
        with pytest.raises(ErrorSeguridadCifrado):
            CifradorAESGCM.descifrar(clave, manipulado, datos_asociados_esperados=aad)


def test_rechaza_record_swap_aad_y_clave_incorrecta():
    clave_correcta = CifradorAESGCM.generar_clave()
    clave_erronea = CifradorAESGCM.generar_clave()
    paquete = CifradorAESGCM.cifrar(
        clave_correcta, b"SIN_ANTECEDENTES", datos_asociados=b"87654321X"
    )

    # AAD distinto (ataque de copia de ficha entre ciudadanos)
    with pytest.raises(ErrorSeguridadCifrado):
        CifradorAESGCM.descifrar(
            clave_correcta, paquete, datos_asociados_esperados=b"11111111H"
        )

    # Clave incorrecta
    with pytest.raises(ErrorSeguridadCifrado):
        CifradorAESGCM.descifrar(
            clave_erronea, paquete, datos_asociados_esperados=b"87654321X"
        )


def test_validacion_parametros_invalidos_aes_gcm():
    with pytest.raises(ErrorSeguridadCifrado):
        CifradorAESGCM.cifrar(b"clave-corta", b"datos")

    clave = CifradorAESGCM.generar_clave()
    with pytest.raises(ErrorSeguridadCifrado):
        CifradorAESGCM.cifrar(clave, b"")
