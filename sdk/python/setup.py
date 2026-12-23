from pathlib import Path

from setuptools import setup, find_packages

_HERE = Path(__file__).resolve().parent


def _read_readme() -> str:
    """README lives at the repo root (../../README.md relative to this file)."""
    for candidate in (_HERE / "README.md", _HERE.parent.parent / "README.md"):
        if candidate.is_file():
            with candidate.open(encoding="utf-8") as fh:
                return fh.read()
    return ""


# Post-quantum signing (ML-DSA / ML-KEM) uses cryptography >= 49.0. 47.x has the API but no backend; 48.x passes NIST
# sign/verify vectors but its verify_mu deviates from FIPS 204 (fixed in 49.0), so 49.0 is the validated floor.
_PQ = ["cryptography>=49.0"]
_CRYPTO = ["pqcrypto>=0.1,<1", "liboqs-python>=0.9,<1"]
_OBSERVABILITY = ["opentelemetry-api>=1.20,<2", "opentelemetry-sdk>=1.20,<2"]
_STORAGE = ["sqlalchemy>=2.0,<3", "psycopg2-binary>=2.9,<3"]
_YAML = ["pyyaml>=6.0,<7"]
_ML = ["numpy>=1.26"]
_TEST = ["pytest>=8.0", "pytest-asyncio>=0.23", "cryptography>=49.0", "jsonschema>=4.18", "referencing>=0.30", "rfc3339-validator>=0.1", "pyyaml>=6.0,<7"]

setup(
    name="ocp-ethics",
    version="2.1.0",
    description="OCP Ethics Module — Production-grade governance for AI-to-AI communication",
    long_description=_read_readme(),
    long_description_content_type="text/markdown",
    author="OCP Foundation",
    author_email="dev@opencognitionprotocol.org",
    url="https://github.com/opencognitionprotocol/ocp-protocol",
    license="MIT",
    packages=find_packages(exclude=["tests", "tests.*"]),
    python_requires=">=3.10",
    install_requires=["cryptography>=42.0"],
    extras_require={
        "pq": _PQ,
        "crypto": _CRYPTO,
        "observability": _OBSERVABILITY,
        "storage": _STORAGE,
        "yaml": _YAML,
        "ml": _ML,
        "test": _TEST,
        "all": _PQ + _CRYPTO + _OBSERVABILITY + _STORAGE + _YAML + _ML,
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Topic :: Security :: Cryptography",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
    ],
)
