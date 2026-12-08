#!/usr/bin/env bash

# Cryptographic Agility Framework
# Linux development environment setup

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    echo "Please run: source setup_environment.sh"
    exit 1
fi

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ ! -f "$PROJECT_ROOT/.venv/bin/activate" ]; then
    echo "ERROR: Python virtual environment not found."
    return 1
fi

source "$PROJECT_ROOT/.venv/bin/activate"

export OQS_INSTALL_PATH="$HOME/_oqs"

export LD_LIBRARY_PATH="$HOME/_oqs/lib:$HOME/_oqs/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

echo "========================================"
echo "Cryptographic Agility Framework"
echo "========================================"

echo "Project: $PROJECT_ROOT"
echo "Python: $(python --version)"
echo "OQS installation: $OQS_INSTALL_PATH"

if ! python -c "import ctypes; ctypes.CDLL('liboqs.so')"; then
    echo "ERROR: Native liboqs loading failed."
    return 1
fi

if ! python - <<'PY'
import oqs

print("Native liboqs:", oqs.oqs_version())
print("Python wrapper:", oqs.oqs_python_version())

required = {
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "FrodoKEM-976-AES"
}

available = set(oqs.get_enabled_kem_mechanisms())
missing = required - available

if missing:
    raise RuntimeError(f"Missing algorithms: {sorted(missing)}")

print("All required PQC algorithms available.")
PY
then
    echo "ERROR: PQC environment verification failed."
    return 1
fi

echo "========================================"
echo "Environment ready for development."
echo "========================================"
