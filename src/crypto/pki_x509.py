"""
Módulo de Infraestructura de Clave Pública (PKI) basada en certificados X.509 v3.

Resuelve de forma criptográfica la vinculación fiable entre la clave pública ECDSA
y la identidad de cada Funcionario emisor mediante una Autoridad Certificadora (CA)
propia del Ministerio de Justicia.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from src.exceptions import ErrorSeguridadPKI
from src.logging_config import obtener_logger

_logger = obtener_logger("pki")


class AutoridadCertificadoraPKI:
    """
    Gestiona la CA Raíz del Ministerio de Justicia, la emisión de certificados X.509
    para funcionarios y la validación estricta de la cadena de confianza.
    """

    NOMBRE_ORGANIZACION = "Ministerio de Justicia"
    UNIDAD_ORGANIZATIVA = "Registro Central de Penados"
    CODIGO_PAIS = "ES"

    @classmethod
    def crear_certificado_ca_raiz(
        cls,
        clave_privada_ca: ec.EllipticCurvePrivateKey,
        nombre_comun: str = "CA Raiz Ministerio de Justicia - Registro Central de Penados",
        dias_validez: int = 3650,
    ) -> x509.Certificate:
        """Emite el certificado X.509 v3 autofirmado de la Autoridad Certificadora raíz."""
        if not isinstance(clave_privada_ca, ec.EllipticCurvePrivateKey):
            raise ErrorSeguridadPKI("La clave privada de la CA debe ser ECDSA.")
        if dias_validez <= 0:
            raise ErrorSeguridadPKI("La validez de la CA debe ser positiva.")

        ahora = datetime.now(timezone.utc) - timedelta(minutes=1)
        clave_publica_ca = clave_privada_ca.public_key()

        nombre = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, cls.CODIGO_PAIS),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, cls.NOMBRE_ORGANIZACION),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, cls.UNIDAD_ORGANIZATIVA),
                x509.NameAttribute(NameOID.COMMON_NAME, nombre_comun),
            ]
        )

        cert_ca = (
            x509.CertificateBuilder()
            .subject_name(nombre)
            .issuer_name(nombre)
            .public_key(clave_publica_ca)
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora)
            .not_valid_after(ahora + timedelta(days=dias_validez))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(clave_publica_ca),
                critical=False,
            )
            .sign(private_key=clave_privada_ca, algorithm=hashes.SHA256())
        )

        _logger.info(
            "Certificado X.509 CA Raíz emitido | Serial: %s | Validez: %d días",
            hex(cert_ca.serial_number),
            dias_validez,
        )
        return cert_ca

    @classmethod
    def emitir_certificado_funcionario(
        cls,
        clave_publica_func: ec.EllipticCurvePublicKey,
        dni_func: str,
        nombre_func: str,
        cert_ca: x509.Certificate,
        clave_privada_ca: ec.EllipticCurvePrivateKey,
        dias_validez: int = 365,
    ) -> x509.Certificate:
        """Emite un certificado X.509 de entidad final vinculando DNI y clave pública."""
        if not isinstance(clave_publica_func, ec.EllipticCurvePublicKey):
            raise ErrorSeguridadPKI("La clave pública del funcionario debe ser ECDSA.")
        if not isinstance(clave_privada_ca, ec.EllipticCurvePrivateKey):
            raise ErrorSeguridadPKI("La clave privada de la CA debe ser ECDSA.")
        if not isinstance(cert_ca, x509.Certificate):
            raise ErrorSeguridadPKI("El certificado de la CA es inválido.")
        if not dni_func or not nombre_func:
            raise ErrorSeguridadPKI("El DNI y el nombre del funcionario son obligatorios.")
        if dias_validez <= 0:
            raise ErrorSeguridadPKI("Los días de validez deben ser positivos.")

        ahora = datetime.now(timezone.utc) - timedelta(minutes=1)
        sujeto = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, cls.CODIGO_PAIS),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, cls.NOMBRE_ORGANIZACION),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, cls.UNIDAD_ORGANIZATIVA),
                x509.NameAttribute(NameOID.COMMON_NAME, nombre_func),
                x509.NameAttribute(NameOID.SERIAL_NUMBER, dni_func),
            ]
        )

        cert_func = (
            x509.CertificateBuilder()
            .subject_name(sujeto)
            .issuer_name(cert_ca.subject)
            .public_key(clave_publica_func)
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora)
            .not_valid_after(ahora + timedelta(days=dias_validez))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=True,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(clave_publica_func),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(cert_ca.public_key()),
                critical=False,
            )
            .sign(private_key=clave_privada_ca, algorithm=hashes.SHA256())
        )

        _logger.info(
            "Certificado X.509 de funcionario emitido | Titular: %s | Serial: %s",
            dni_func,
            hex(cert_func.serial_number),
        )
        return cert_func

    @classmethod
    def exportar_certificado_pem(cls, certificado: x509.Certificate) -> bytes:
        """Exporta un certificado X.509 en formato PEM."""
        if not isinstance(certificado, x509.Certificate):
            raise ErrorSeguridadPKI("Certificado X.509 inválido para exportar.")
        return certificado.public_bytes(serialization.Encoding.PEM)

    @classmethod
    def cargar_certificado_pem(cls, pem_bytes: bytes) -> x509.Certificate:
        """Carga un certificado X.509 desde bytes PEM."""
        if not isinstance(pem_bytes, bytes) or not pem_bytes:
            raise ErrorSeguridadPKI("El PEM del certificado X.509 está vacío.")
        try:
            return x509.load_pem_x509_certificate(pem_bytes)
        except (ValueError, TypeError) as exc:
            raise ErrorSeguridadPKI("Certificado X.509 PEM inválido o corrupto.") from exc

    @classmethod
    def extraer_dni_certificado(cls, certificado: x509.Certificate) -> str:
        """Extrae el atributo SERIAL_NUMBER (DNI/NIE) del Subject del certificado."""
        attrs = certificado.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
        if not attrs:
            raise ErrorSeguridadPKI(
                "El certificado X.509 no contiene identificador de funcionario (SERIAL_NUMBER)."
            )
        return str(attrs[0].value)

    @classmethod
    def verificar_certificado_funcionario(
        cls,
        cert_func: x509.Certificate,
        cert_ca: x509.Certificate,
        dni_esperado: Optional[str] = None,
        momento_utc: Optional[datetime] = None,
    ) -> ec.EllipticCurvePublicKey:
        """
        Verifica completamente la cadena PKI del certificado de funcionario frente
        a la CA raíz de confianza y devuelve su clave pública ECDSA verificada.

        Comprobaciones realizadas:
        1. Vigencia temporal de la CA y del certificado del funcionario.
        2. Restricciones básicas (BasicConstraints: CA=True para raíz, CA=False para funcionario).
        3. Usos de clave (KeyUsage: key_cert_sign en CA, digital_signature en funcionario).
        4. Firma criptográfica de la CA (autofirma raíz + emisión directa del funcionario).
        5. Vinculación de identidad (SERIAL_NUMBER == dni_esperado si se indica).
        6. Curva elíptica segura SECP256R1.
        """
        ahora = momento_utc or datetime.now(timezone.utc)
        if ahora.tzinfo is None:
            ahora = ahora.replace(tzinfo=timezone.utc)

        # 1. Validar certificado CA raíz
        try:
            bc_ca = cert_ca.extensions.get_extension_for_class(x509.BasicConstraints).value
            ku_ca = cert_ca.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound as exc:
            raise ErrorSeguridadPKI("El certificado de CA carece de extensiones obligatorias.") from exc

        if not bc_ca.ca or not ku_ca.key_cert_sign:
            raise ErrorSeguridadPKI("El certificado raíz no está autorizado como Autoridad Certificadora.")

        if ahora < cert_ca.not_valid_before_utc or ahora > cert_ca.not_valid_after_utc:
            raise ErrorSeguridadPKI("El certificado de la CA raíz está caducado o aún no es válido.")

        try:
            cert_ca.verify_directly_issued_by(cert_ca)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise ErrorSeguridadPKI("La autofirma de la CA raíz es inválida.") from exc

        # 2. Validar restricciones y vigencia del certificado del funcionario
        try:
            bc_func = cert_func.extensions.get_extension_for_class(x509.BasicConstraints).value
            ku_func = cert_func.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound as exc:
            raise ErrorSeguridadPKI(
                "El certificado del funcionario carece de extensiones X.509 obligatorias."
            ) from exc

        if bc_func.ca:
            raise ErrorSeguridadPKI(
                "Certificado de funcionario rechazado: BasicConstraints indica CA=True."
            )
        if not ku_func.digital_signature:
            raise ErrorSeguridadPKI(
                "Certificado de funcionario rechazado: no habilitado para firma digital."
            )

        if ahora < cert_func.not_valid_before_utc or ahora > cert_func.not_valid_after_utc:
            raise ErrorSeguridadPKI(
                "El certificado X.509 del funcionario está caducado o aún no es válido."
            )

        # 3. Verificar firma criptográfica emitida directamente por la CA raíz
        try:
            cert_func.verify_directly_issued_by(cert_ca)
        except (ValueError, TypeError, InvalidSignature) as exc:
            _logger.warning(
                "Verificación PKI X.509 RECHAZADA | El certificado no está firmado por la CA de confianza"
            )
            raise ErrorSeguridadPKI(
                "Certificado X.509 rechazado: no ha sido emitido por la CA del Ministerio de Justicia."
            ) from exc

        # 4. Verificar coincidencia de identidad (DNI)
        dni_cert = cls.extraer_dni_certificado(cert_func)
        if dni_esperado is not None and dni_cert != dni_esperado:
            _logger.warning(
                "Verificación PKI X.509 RECHAZADA | DNI del certificado (%s) != emisor esperado (%s)",
                dni_cert,
                dni_esperado,
            )
            raise ErrorSeguridadPKI(
                "El DNI del certificado X.509 no coincide con el funcionario emisor declarado."
            )

        # 5. Validar curva pública
        clave_pub = cert_func.public_key()
        if not isinstance(clave_pub, ec.EllipticCurvePublicKey) or not isinstance(
            clave_pub.curve, ec.SECP256R1
        ):
            raise ErrorSeguridadPKI(
                "La clave pública del certificado X.509 no utiliza la curva segura SECP256R1."
            )

        _logger.info(
            "Verificación PKI X.509 OK | Emisor certificado: %s | Cadena CA válida",
            dni_cert,
        )
        return clave_pub
