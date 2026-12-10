# Installation Guide

## 1. Recommended platform

Ubuntu 24.04 or a compatible WSL2 Ubuntu environment.

The native liboqs library must be installed and accessible to the Python wrapper.

## 2. Install system dependencies

```bash
sudo apt update

sudo apt install -y \
build-essential \
cmake \
ninja-build \
git \
libssl-dev \
python3 \
python3-dev \
python3-venv \
python3-pip
```

## 3. Build native liboqs

```bash
mkdir -p ~/dependencies

cd ~/dependencies

git clone https://github.com/open-quantum-safe/liboqs.git

cd liboqs

git checkout 5a1a854b0dc9f2141bdc771c555ee60c37950183
```

Configure:

```bash
cmake -S . -B build -G Ninja \
-DCMAKE_BUILD_TYPE=Release \
-DBUILD_SHARED_LIBS=ON \
-DOQS_BUILD_ONLY_LIB=ON \
-DCMAKE_INSTALL_PREFIX="$HOME/_oqs"
```

Build and install:

```bash
cmake --build build --parallel 2

cmake --install build
```

The build may require additional time depending on hardware.

## 4. Install the framework

```bash
mkdir -p ~/projects

cd ~/projects

git clone https://github.com/Raja-Bhargavi/Cryptographic-Agility-Framework.git

cd Cryptographic-Agility-Framework

python3 -m venv .venv

source .venv/bin/activate
```

Configure native library discovery:

```bash
export OQS_INSTALL_PATH="$HOME/_oqs"

export LD_LIBRARY_PATH="$HOME/_oqs/lib:$HOME/_oqs/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
```

Install Python dependencies:

```bash
python -m pip install --upgrade pip

python -m pip install -r requirements.txt
```

## 5. Verify the native library

```bash
python - <<'PY'
import ctypes

ctypes.CDLL("liboqs.so")

print("Native liboqs loaded successfully")
PY
```

## 6. Verify PQC support

```bash
python - <<'PY'
import oqs

required = {
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "FrodoKEM-976-AES",
}

enabled = set(
    oqs.get_enabled_kem_mechanisms()
)

missing = required - enabled

print("liboqs version:", oqs.oqs_version())

print("Missing mechanisms:", missing)

if missing:
    raise RuntimeError("Required PQC mechanisms unavailable")

print("PQC dependency verification passed")
PY
```

## 7. Activate the framework environment

```bash
source setup_environment.sh
```

Use source rather than executing the script as a separate shell process.

## 8. Verify the framework

```bash
python -m pip check

python -m pytest -q
```

## 9. Configure demonstration authentication

```bash
export CRYPTO_AGILITY_PSK="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

The generated key is intended for the local experimental session. Production key provisioning is outside the scope of this prototype.

## 10. Run the experiments

```bash
python -m benchmarks.run_all
```

For reproducible measurements, avoid concurrent CPU-intensive workloads and record the hardware, operating system and Git commit.

## 11. Troubleshooting

### Native liboqs cannot be loaded

Verify OQS_INSTALL_PATH and LD_LIBRARY_PATH, and confirm that the shared library exists under the configured installation directory.

### Required PQC mechanism unavailable

Verify the native liboqs version, build configuration and enabled KEM mechanisms.

### Authentication failure

Verify that both endpoints possess the same valid pre-shared key.

### Port already in use

Stop the previous local demonstration server or select an available port where supported.

### WSL resource constraints

Record the configured processor and memory limits. Do not directly combine WSL measurements with native Ubuntu measurements.

## 12. Installation limitations

The installation procedure targets the Linux experimental environment. Windows-native installation is not part of the verified final environment.

The framework should not be deployed as a production secure communication service.