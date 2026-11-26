"""
Validadores de entrada y utilidades de serialización canónica.

Valida estrictamente identidades (DNI/NIE español), política de contraseñas
robustas, roles permitidos, textos descriptivos y codificación JSON determinista
para cálculo de HMAC y firmas digitales.
"""

import json
import re
from typing import Any, Optional

from src.exceptions import ErrorValidacion

# Expresiones regulares
_TABLA_LETRAS_DNI = "TRWAGMYFPDXBNJZSQVHLCKE"
_MAPEO_PREFIJO_NIE = {"X": "0", "Y": "1", "Z": "2"}
_PATRON_DNI = re.compile(r"^\d{8}[A-Z]$")
_PATRON_NIE = re.compile(r"^[XYZ]\d{7}[A-Z]$")

# Sets inmutables
ROLES_PERMITIDOS = frozenset({"funcionario", "ciudadano", "verificador"})
ESTADOS_ANTECEDENTE = frozenset({"VIGENTE", "CANCELADO"})

# Patrones débiles fáciles no seguros de adivinar
_PATRONES_DEBILES = (
    "password",
    "contrasena",
    "contraseña",
    "123",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "ministerio",
    "abcdef",
    "alumnos",
)


def normalizar_y_validar_dni(dni: str) -> str:
    """
    Normaliza y valida un DNI o NIE español comprobando su dígito de control mod 23.

    Lanza ErrorValidacion si el formato o la letra de control son incorrectos.
    """
    if not isinstance(dni, str):
        raise ErrorValidacion("El DNI/NIE debe ser una cadena de texto.")

    limpio = re.sub(r"[\s\-]", "", dni.strip().upper())
    if not limpio:
        raise ErrorValidacion("El DNI/NIE no puede estar vacío.")

    if _PATRON_DNI.match(limpio):
        numero_str = limpio[:8]
        letra_recibida = limpio[8]
    elif _PATRON_NIE.match(limpio):
        numero_str = _MAPEO_PREFIJO_NIE[limpio[0]] + limpio[1:8]
        letra_recibida = limpio[8]
    else:
        raise ErrorValidacion(
            "Formato de DNI/NIE inválido. Debe ser 8 dígitos + letra (DNI) o X/Y/Z + 7 dígitos + letra (NIE)."
        )

    letra_esperada = _TABLA_LETRAS_DNI[int(numero_str) % 23]
    if letra_recibida != letra_esperada:
        raise ErrorValidacion(
            f"Letra de control del DNI/NIE inválida para '{limpio}'."
        )

    return limpio


def validar_contrasena_robusta(contrasena: str, dni: Optional[str] = None) -> None:
    """
    Verifica que la contraseña cumple con la política mínima de robustez:
    - Entre 12 y 128 caracteres.
    - Sin espacios en blanco al inicio o al final.
    - Al menos 1 mayúscula, 1 minúscula, 1 dígito y 1 símbolo no alfanumérico.
    - No contiene el DNI/NIE ni palabras o secuencias triviales.
    """
    if not isinstance(contrasena, str):
        raise ErrorValidacion("La contraseña debe ser una cadena de texto.")

    if contrasena != contrasena.strip():
        raise ErrorValidacion(
            "La contraseña no puede empezar ni terminar con espacios en blanco."
        )

    if len(contrasena) < 12 or len(contrasena) > 128:
        raise ErrorValidacion(
            "La contraseña debe tener entre 12 y 128 caracteres."
        )

    tiene_mayus = any(c.isupper() for c in contrasena)
    tiene_minus = any(c.islower() for c in contrasena)
    tiene_digito = any(c.isdigit() for c in contrasena)
    tiene_simbolo = any(not c.isalnum() and not c.isspace() for c in contrasena)

    if not (tiene_mayus and tiene_minus and tiene_digito and tiene_simbolo):
        raise ErrorValidacion(
            "La contraseña debe incluir al menos una mayúscula, una minúscula, un dígito y un símbolo especial."
        )

    minusculas = contrasena.lower()
    for patron in _PATRONES_DEBILES:
        if patron in minusculas:
            raise ErrorValidacion(
                "La contraseña contiene un patrón o palabra demasiado predecible."
            )

    if dni:
        dni_norm = re.sub(r"[\s\-]", "", dni.strip().lower())
        if dni_norm and (dni_norm in minusculas or dni_norm[:-1] in minusculas):
            raise ErrorValidacion(
                "La contraseña no puede contener el DNI/NIE del usuario."
            )


def validar_nombre_completo(nombre: str) -> str:
    """Valida y normaliza un nombre completo entre 3 y 120 caracteres."""
    if not isinstance(nombre, str):
        raise ErrorValidacion("El nombre completo debe ser una cadena de texto.")
    limpio = " ".join(nombre.split())
    if len(limpio) < 3 or len(limpio) > 120:
        raise ErrorValidacion(
            "El nombre completo debe tener entre 3 y 120 caracteres."
        )
    return limpio


def validar_rol(rol: str) -> str:
    """Valida que el rol pertenezca al conjunto permitido del sistema."""
    if not isinstance(rol, str):
        raise ErrorValidacion("El rol debe ser una cadena de texto.")
    rol_norm = rol.strip().lower()
    if rol_norm not in ROLES_PERMITIDOS:
        raise ErrorValidacion(
            f"Rol inválido '{rol}'. Roles permitidos: {', '.join(sorted(ROLES_PERMITIDOS))}."
        )
    return rol_norm


def validar_texto_no_vacio(
    valor: str, nombre_campo: str, longitud_min: int = 2, longitud_max: int = 500
) -> str:
    """Valida un campo de texto genérico no vacío y acotado en longitud."""
    if not isinstance(valor, str):
        raise ErrorValidacion(f"El campo '{nombre_campo}' debe ser texto.")
    limpio = " ".join(valor.split())
    if len(limpio) < longitud_min or len(limpio) > longitud_max:
        raise ErrorValidacion(
            f"El campo '{nombre_campo}' debe tener entre {longitud_min} y {longitud_max} caracteres."
        )
    return limpio


def serializar_json_canonico(datos: Any) -> bytes:
    """
    Serializa un objeto JSON de forma determinista (claves ordenadas y sin espacios
    superfluos) en texto UTF-8 para garantizar hashes, HMAC y firmas reproducibles.
    """
    try:
        cadena = json.dumps(
            datos,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return cadena.encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ErrorValidacion(f"No se pudo serializar JSON canónico: {exc}") from exc
