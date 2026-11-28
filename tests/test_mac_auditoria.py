"""Pruebas unitarias positivas y negativas de etiquetas HMAC-SHA256 y cadena de auditoría."""

from pathlib import Path

import pytest

from src.crypto.mac_auditoria import AutenticadorHMAC
from src.exceptions import ErrorSeguridadMAC
from src.services.auditoria_service import ServicioAuditoria
from src.storage.repositorio import RepositorioArchivos


def test_hmac_generacion_y_verificacion_positiva():
    clave = AutenticadorHMAC.generar_clave()
    assert len(clave) == 32

    msg = b"SEQ=1|ACTOR=12345678Z|ACCION=EMITIR_CERTIFICADO"
    tag = AutenticadorHMAC.calcular_mac(clave, msg)
    assert len(tag) == 64
    assert AutenticadorHMAC.verificar_mac(clave, msg, tag) is True


def test_hmac_rechaza_manipulacion_mensaje_tag_o_clave():
    clave = AutenticadorHMAC.generar_clave()
    clave_falsa = AutenticadorHMAC.generar_clave()
    msg = b"SEQ=1|ACTOR=12345678Z|ACCION=EMITIR_CERTIFICADO"
    tag = AutenticadorHMAC.calcular_mac(clave, msg)

    # Alterar 1 byte del mensaje
    msg_alterado = b"SEQ=2|ACTOR=12345678Z|ACCION=EMITIR_CERTIFICADO"
    with pytest.raises(ErrorSeguridadMAC):
        AutenticadorHMAC.verificar_mac(clave, msg_alterado, tag)

    # Alterar 1 nibble del tag
    primer_char = "0" if tag[0] != "0" else "1"
    tag_alterado = primer_char + tag[1:]
    with pytest.raises(ErrorSeguridadMAC):
        AutenticadorHMAC.verificar_mac(clave, msg, tag_alterado)

    # Clave incorrecta
    with pytest.raises(ErrorSeguridadMAC):
        AutenticadorHMAC.verificar_mac(clave_falsa, msg, tag)


def _crear_auditoria_con_3_eventos(tmp_path: Path):
    repo = RepositorioArchivos(tmp_path)
    repo.asegurar_directorios()
    auditoria = ServicioAuditoria(repo)
    k_hmac = AutenticadorHMAC.generar_clave()

    for idx in range(1, 4):
        auditoria.registrar_evento(
            k_hmac=k_hmac,
            actor_dni="12345678Z",
            actor_rol="funcionario",
            accion=f"ACCION_{idx}",
            objetivo_dni="87654321X",
            detalles={"paso": idx},
        )
    return repo, auditoria, k_hmac


def test_cadena_auditoria_detecta_alteracion_borrado_reorden_replay_y_truncado(
    tmp_path: Path,
):
    repo, auditoria, k_hmac = _crear_auditoria_con_3_eventos(tmp_path)
    estado = auditoria.verificar_cadena_completa(k_hmac)
    assert estado["valido"] is True
    assert estado["total_eventos"] == 3

    original = repo.leer_json(repo.audit_log_path)

    # 1. Modificar contenido del evento 2
    modificado = [dict(e) for e in original]
    modificado[1]["accion"] = "ACCION_MANIPULADA"
    repo.guardar_json_atomico(repo.audit_log_path, modificado)
    with pytest.raises(ErrorSeguridadMAC):
        auditoria.verificar_cadena_completa(k_hmac)

    # 2. Borrar evento intermedio
    sin_intermedio = [original[0], original[2]]
    repo.guardar_json_atomico(repo.audit_log_path, sin_intermedio)
    with pytest.raises(ErrorSeguridadMAC):
        auditoria.verificar_cadena_completa(k_hmac)

    # 3. Reordenar eventos 1 y 2
    reordenado = [original[1], original[0], original[2]]
    repo.guardar_json_atomico(repo.audit_log_path, reordenado)
    with pytest.raises(ErrorSeguridadMAC):
        auditoria.verificar_cadena_completa(k_hmac)

    # 4. Repetición (replay) de evento 2
    repetido = [original[0], original[1], original[1], original[2]]
    repo.guardar_json_atomico(repo.audit_log_path, repetido)
    with pytest.raises(ErrorSeguridadMAC):
        auditoria.verificar_cadena_completa(k_hmac)

    # 5. Truncamiento de la cola (borrar el último evento) -> detectado por audit_anchor.json
    truncado = original[:-1]
    repo.guardar_json_atomico(repo.audit_log_path, truncado)
    with pytest.raises(ErrorSeguridadMAC):
        auditoria.verificar_cadena_completa(k_hmac)
