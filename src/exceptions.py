"""
Jerarquía de excepciones personalizadas de la aplicación.

Permite separar errores de validación de entrada, errores de autorización,
fallos de autenticación y fallos explícitos de verificación criptográfica
(fail-closed), evitando la exposición de secretos o trazas internas al usuario.
"""


class ErrorAplicacion(Exception):
    """Excepción base de toda la aplicación."""


class ErrorValidacion(ErrorAplicacion):
    """Datos de entrada inválidos o formato incorrecto (DNI, contraseña, JSON, etc.)."""


class ErrorSeguridad(ErrorAplicacion):
    """Excepción base para fallos de seguridad o verificaciones criptográficas."""


class ErrorAutenticacion(ErrorSeguridad):
    """Credenciales incorrectas, código 2FA inválido o sesión inválida."""


class ErrorCuentaBloqueada(ErrorAutenticacion):
    """Cuenta bloqueada temporalmente tras superar el límite de intentos fallidos."""


class ErrorAutorizacion(ErrorSeguridad):
    """El usuario autenticado no tiene permisos suficientes para la operación."""


class ErrorSeguridadCifrado(ErrorSeguridad):
    """Fallo en cifrado/descifrado AES-256-GCM (tag inválido, AAD no coincide o paquete corrupto)."""


class ErrorSeguridadMAC(ErrorSeguridad):
    """Fallo en verificación HMAC-SHA256 o inconsistencia en la cadena de auditoría."""


class ErrorSeguridadFirma(ErrorSeguridad):
    """Fallo en firma/verificación ECDSA o al desbloquear una clave privada PKCS#8."""


class ErrorSeguridadPKI(ErrorSeguridad):
    """Fallo al validar certificados X.509, cadena de confianza de la CA o vigencia."""


class ErrorGestionClaves(ErrorSeguridad):
    """Error en inicialización, envoltura o derivación de claves en el almacén."""
