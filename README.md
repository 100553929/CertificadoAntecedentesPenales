# Sistema de Gestión y Emisión de Certificados de Antecedentes Penales

Aplicación en Python que simula el **Registro Central de Penados del Ministerio de Justicia**, diseñada para cumplir íntegramente con los requisitos de la práctica final de *Criptografía y Seguridad Informática (UC3M)*.

## Roles del Sistema

1. **Funcionario** (`funcionario`):
   - El administrador inicializa la Autoridad Certificadora (CA Raíz X.509) y el almacén de claves, y puede dar de alta a nuevos funcionarios.
   - Registra, consulta y cancela expedientes penales cifrados en reposo.
   - Emite certificados firmados digitalmente con su clave privada ECDSA y revoca certificados emitidos.
   - Verifica la integridad completa del registro de auditoría HMAC-SHA256.
2. **Ciudadano** (`ciudadano`):
   - Se registra en el sistema, configura opcionalmente 2FA TOTP, solicita certificados y consulta los emitidos a su nombre.
3. **Entidad Verificadora** (`verificador` o acceso público):
   - Verifica externamente cualquier certificado JSON emitido comprobando la cadena PKI X.509 contra la CA del Ministerio, la firma digital ECDSA-SHA256, la vigencia temporal y el registro firmado de revocaciones.

---

## Decisiones Criptográficas y Parámetros

| Bloque | Algoritmo / Estándar | Parámetros | Uso y Justificación |
| :--- | :--- | :--- | :--- |
| **1. Autenticación de Usuarios** | `PBKDF2-HMAC-SHA256` + `TOTP (HMAC-SHA256)` | `>= 600.000` iteraciones, salt CSPRNG `16 B` (128 bits), TOTP `6` dígitos / `30 s` con anti-replay | Hash robusto frente a diccionario/tablas arcoíris, verificación en tiempo constante (`verify()`), mitigación de enumeración y bloqueo tras 5 intentos fallidos. El secreto TOTP se cifra con AES-256-GCM en `users.json`. |
| **2. Cifrado y Descifrado** | `AES-256-GCM` (AEAD) | Clave `256 bits` (`32 B`), nonce CSPRNG `96 bits` (`12 B`), tag `128 bits` (`16 B`), `AAD = DNI` | Cifrado en reposo de `data/criminal_records.json` con confidencialidad e integridad simultáneas. El AAD impide ataques de intercambio de expedientes (*Record Swap*). |
| **3. Etiquetas MAC / Integridad** | `HMAC-SHA256` encadenado + ancla | Clave secreta `256 bits` (`32 B`), verificación en tiempo constante, `prev_hmac` + `audit_anchor.json` | Protege el registro legible `data/audit_log.json` contra alteración, borrado, reordenación, repetición y truncamiento de cola. |
| **4. Firma Digital y PKI** | `ECDSA` + `SHA-256` + `X.509 v3` | Curva `SECP256R1` (NIST P-256, 256 bits ~ RSA-3072) | Esquema aleatorio con apéndice bajo el paradigma *«Resume y firma»*. Cada certificado penal incluye el certificado X.509 del funcionario emitido por la CA Raíz del Ministerio. |
| **5. Gestión de Claves** | `Envelope Encryption` + `HKDF-SHA256` + `PKCS#8` | `K_master` 256 bits envuelta por funcionario con KEK (`PBKDF2`), subclaves `K_db`, `K_hmac`, `K_totp` en RAM | Ninguna clave simétrica ni clave privada sin cifrar se guarda en disco. Cada operación AEAD usa un nonce fresco `os.urandom(12)`. |

---

## Estructura del Proyecto

```text
cripto/
├── .gitignore
├── requirements.txt
├── README.md
├── src/
│   ├── exceptions.py                 # Excepciones tipadas (fail-closed)
│   ├── logging_config.py             # Logging seguro [CRYPTO-LOG] sin secretos
│   ├── validadores.py                # Validación DNI/NIE, contraseñas y JSON canónico
│   ├── crypto/
│   │   ├── autenticacion_kdf.py      # PBKDF2-HMAC-SHA256, HKDF-SHA256 y 2FA TOTP
│   │   ├── cifrado_aead.py           # AES-256-GCM con separación de tag y AAD
│   │   ├── mac_auditoria.py          # HMAC-SHA256 y ancla de integridad
│   │   ├── firma_digital.py          # ECDSA P-256 + PKCS#8 cifrado
│   │   └── pki_x509.py               # CA Raíz X.509 y validación de cadena
│   ├── storage/
│   │   └── repositorio.py            # Lectura/escritura atómica y permisos 0o600/0o700
│   ├── services/
│   │   ├── gestor_claves.py          # Key wrapping de K_master y derivación en RAM
│   │   ├── auditoria_service.py      # Cadena HMAC-SHA256 en audit_log.json
│   │   ├── auth_service.py           # Registro, login 2FA, bloqueo y rotación
│   │   ├── expedientes_service.py    # Alta, consulta y cancelación cifrada
│   │   └── certificados_service.py   # Solicitud, emisión, revocación y verificación
│   ├── demo.py                       # Demostración automática (casos positivos y ataques)
│   └── main.py                       # Menú CLI interactivo por roles
└── tests/
    ├── conftest.py
    ├── test_autenticacion_kdf.py
    ├── test_cifrado_aead.py
    ├── test_mac_auditoria.py
    ├── test_firma_digital_pki.py
    └── test_integracion_sistema.py
```

---

## Instalación y Ejecución desde Entorno Limpio

### Requisitos y dependencias
- Python `>= 3.11` (probado con **Python 3.13.9**).
- `cryptography>=42.0.0` (probado con **cryptography 50.0.2**).
- `pytest>=8.0.0` (probado con **pytest 9.1.1**).

### Pasos de instalación

```bash
python -m venv .venv
# En Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# En Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

### Comandos principales

1. **Ejecutar la batería completa de pruebas unitarias y de integración** (positivas y negativas):
   ```bash
   python -m pytest -v
   ```
2. **Ejecutar el guion reproducible de demostración** (en sandbox temporal sin ensuciar el repositorio):
   ```bash
   python -m src.demo
   ```
3. **Iniciar la aplicación interactiva por consola (CLI)**:
   ```bash
   python -m src.main
   ```
   *(Opcionalmente, `python -m src.main --data-dir ./datos_prueba` para aislar los ficheros en un directorio concreto).*
