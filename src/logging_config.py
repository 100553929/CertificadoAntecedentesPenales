"""
Configuración de registro seguro (logging) para metadatos criptográficos.

Los mensajes emitidos con este logger documentan algoritmo, longitud de clave,
tamaño de nonce/tag, hashes públicos o resultados de verificación, pero NUNCA
deben incluir claves secretas, contraseñas, semillas TOTP ni datos sensibles en claro.
"""

import logging
import sys
from typing import Optional

_LOGGER_BASE = "registro_penados"


class _FormateadorSeguro(logging.Formatter):
    """Formateador consistente con prefijo [CRYPTO-LOG]."""

    def format(self, record: logging.LogRecord) -> str:
        mensaje = record.getMessage()
        # Si el mensaje ya comienza el prefijo, se devuelve el mensaje directamente
        if mensaje.startswith("[CRYPTO-LOG]"):
            return mensaje
        return f"[CRYPTO-LOG] [{record.levelname}] {mensaje}"


def configurar_logging(nivel: int = logging.INFO, mostrar_consola: bool = True, ruta_archivo: Optional[str] = None) -> logging.Logger:
    """Configura el logger raíz de la aplicación de forma idempotente."""

    logger = logging.getLogger(_LOGGER_BASE)
    # Se asigna un valor de gravedad al log
    logger.setLevel(nivel)
    # Se impide que los mensajes suban al logger raíz
    logger.propagate = False

    # Reemplazar handlers previos para evitar duplicados en reinicializaciones
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    formateador = _FormateadorSeguro()

    # Si mostrar_consola es True se maneja el log para que aparezca
    if mostrar_consola:
        handler_consola = logging.StreamHandler(stream=sys.stdout)
        handler_consola.setLevel(nivel)
        handler_consola.setFormatter(formateador)
        logger.addHandler(handler_consola)

    # Si existe ruta de archivo se guarda en esa ruta el log
    if ruta_archivo:
        handler_archivo = logging.FileHandler(ruta_archivo, encoding="utf-8")
        handler_archivo.setLevel(nivel)
        handler_archivo.setFormatter(formateador)
        logger.addHandler(handler_archivo)

    # Si mostrar_consola es False y no hay archivo, se añade un NullHandler para evitar el lastResort de python
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())

    return logger


def obtener_logger(submodulo: str = "crypto") -> logging.Logger:
    """Devuelve un logger hijo bajo el espacio de nombres de la aplicación."""

    raiz = logging.getLogger(_LOGGER_BASE)
    # COnfigura el log si aún no lo está
    if not raiz.handlers:
        configurar_logging(nivel=logging.INFO, mostrar_consola=True)
    return logging.getLogger(f"{_LOGGER_BASE}.{submodulo}")
