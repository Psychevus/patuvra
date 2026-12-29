"""Which Python a project's pinned packages were made for (a table and a rule; nothing of the platform is asked).

A package with compiled parts comes ready made for the Pythons that its authors had when they published it, and has to be compiled for every later one.
A project whose requirements.txt pins what was current two years ago finds nothing ready for a Python that came out since, and an image without a
compiler cannot build it: `psycopg2-binary==2.9.9` under Python 3.13 ended every build (R14-354). SINCE says from which version on a package is ready for
each Python in LINES (Linux, x86_64). tools/recipes/wheels.py reads that from PyPI and compares it.
"""
from __future__ import annotations

import re

LINES = (11, 12, 13, 14, 15)            # Python 3.x, in the order of the columns: those that still get security fixes, and the newest
TABLE = """
aiohttp 3.8.3 3.9.0 3.10.5 3.13.0 3.14.4
aiokafka 0.8.0 0.9.0 0.12.0 0.13.0 0.15.0
asyncpg 0.27.0 0.29.0 0.30.0 0.31.0 0.32.0
av 12.0.0 12.0.0 13.0.0 15.1.0 17.0.0
bitarray 2.6.1 2.8.2 2.9.3 3.7.2 3.12.0
blake3 0.3.1 0.3.4 1.0.0 1.0.7 1.0.11
blis 0.7.9 1.0.0 1.0.2 1.3.2 1.3.4
bottleneck 1.3.7 1.3.8 1.4.2 1.6.0 1.6.1
brotli 1.0.9 1.1.0 1.1.0 1.2.0 1.2.1
cachebox 1.0.0 1.0.0 4.2.3 5.0.2 6.1.2
cchardet 2.2.0 2.2.0 2.2.0 2.2.0 2.4.0
cffi 1.15.1 1.16.0 1.17.0 2.0.0 2.1.0
clickhouse-driver 0.2.4 0.2.6 0.2.10 0.2.10 -
confluent-kafka 2.0.2 2.3.0 2.6.0 2.12.1 2.16.2
contourpy 1.0.5 1.1.1 1.3.0 1.3.3 1.4.0
cramjam 2.6.0 2.7.0 2.8.4 2.11.0 2.12.0
ctranslate2 2.23.0 3.19.0 4.6.0 4.6.1 4.8.4
cymem 2.0.7 2.0.8 2.0.10 2.0.12 2.0.16
cytoolz 0.12.1 0.12.3 1.0.1 1.1.0 1.2.0
dependency-injector 4.41.0 4.42.0 4.43.0 4.47.0 4.47.0
duckdb 0.6.0 0.10.0 1.1.1 1.4.2 2.0.0
faiss-cpu 1.7.3 1.8.0 1.9.0 1.12.0 1.13.0
fastavro 1.7.0 1.8.4 1.10.0 1.12.1 1.13.0
fastparquet 2022.12.0 2023.10.0 2024.11.0 2025.12.0 2026.11.0
frozenlist 1.3.3 1.4.1 1.4.1 1.4.1 1.4.1
gevent 22.10.1 23.7.0 24.10.1 25.8.1 26.5.0
geventhttpclient 2.0.1 2.0.10 2.3.2 2.3.4 2.4.0
granian 0.1.5 0.7.6 1.5.2 2.4.0 2.8.0
greenlet 1.1.3 3.0.0 3.1.0 3.2.3 3.5.1
grpcio 1.49.1 1.59.0 1.66.2 1.75.1 1.84.0
grpcio-tools 1.49.1 1.59.0 1.66.2 1.75.1 1.84.0
h3 3.7.6 3.7.7 4.1.2 4.3.1 4.5.1
h5py 3.8.0 3.10.0 3.12.1 3.15.0 -
hiredis 2.1.0 2.3.2 3.1.0 3.3.0 3.5.0
httptools 0.5.0 0.6.1 0.6.2 0.7.1 0.9.0
jellyfish 0.11.0 0.11.2 1.1.0 1.2.1 1.3.0
jiter 0.1.0 0.1.0 0.6.0 0.10.0 0.17.0
jsonschema-rs 0.19.1 0.19.1 0.23.0 0.34.0 0.35.0
kiwisolver 1.4.4 1.4.5 1.4.7 1.4.9 1.5.1
levenshtein 0.20.3 0.22.0 0.26.0 0.27.3 0.27.5
llvmlite 0.40.0 0.42.0 0.44.0 0.46.0 0.50.0
lupa 1.14.1 2.1 2.3 2.6 2.9
lxml 4.9.1 4.9.3 5.3.0 6.0.1 6.1.2
lz4 4.1.0 4.3.3 4.4.3 4.4.5 -
matplotlib 3.6.0 3.7.3 3.9.2 3.10.5 3.11.2
ml-dtypes 0.0.2 0.3.0 0.5.0 0.5.3 0.6.0
mmh3 3.1.0 4.1.0 5.0.0 5.2.0 5.3.0
msgpack 1.0.5 1.0.6 1.1.0 1.1.2 1.2.2
msgspec 0.9.1 0.18.3 0.19.0 0.20.0 0.22.0
multidict 6.0.3 6.0.5 6.0.5 6.0.5 6.0.5
murmurhash 1.0.9 1.0.10 1.0.11 1.0.14 1.0.16
numba 0.57.0 0.59.0 0.61.0 0.63.0 0.68.0
numcodecs 0.11.0 0.12.1 0.13.1 0.16.4 0.18.0
numexpr 2.8.4 2.8.7 2.10.2 2.12.0 -
numpy 1.23.2 1.26.0 2.1.0 2.3.2 2.5.2
onnx 1.13.0 1.16.0 1.18.0 1.20.0 1.20.0
onnxruntime 1.15.0 1.17.0 1.20.0 1.24.1 -
opencv-contrib-python 4.5.5 4.5.5 4.5.5 4.5.5 4.5.5
opencv-python 4.5.5 4.5.5 4.5.5 4.5.5 4.5.5
opencv-python-headless 4.5.5 4.5.5 4.5.5 4.5.5 4.5.5
oracledb 1.2.0 1.4.2 2.4.0 3.3.0 26.0.0
orjson 3.7.7 3.9.3 3.10.7 3.11.1 3.12.0
ormsgpack 1.2.4 1.3.0 1.6.0 1.11.0 1.13.0
pandas 1.5.0 2.1.1 2.2.3 2.3.3 3.0.6
pendulum 3.0.0 3.0.0 3.1.0 3.1.0 3.1.0
pikepdf 6.0.2 8.3.0 9.1.1 9.11.0 10.7.1
pillow 9.2.0 10.0.0 10.4.0 11.3.0 12.3.0
preshed 3.0.8 3.0.9 3.0.10 3.0.11 3.0.15
psutil 5.9.4 5.9.4 5.9.4 5.9.4 5.9.4
psycopg-binary 3.1.4 3.1.12 3.2.2 3.2.10 3.3.6
psycopg2-binary 2.9.5 2.9.9 2.9.10 2.9.11 2.9.13
pyarrow 10.0.1 14.0.0 18.0.0 22.0.0 26.0.0
pycares 4.3.0 4.4.0 4.5.0 4.11.0 5.2.0
pyclipper 1.3.0 1.3.0 1.3.0 1.4.0 -
pycryptodome 3.10.1 3.10.1 3.10.1 3.10.1 3.10.1
pycryptodomex 3.10.1 3.10.1 3.10.1 3.10.1 3.10.1
pydantic 2.0 2.0.2 2.8.0 2.12.0 2.14.0
pydantic-core 0.7.0 2.1.2 2.20.0 2.35.0 2.48.0
pymssql 2.2.6 2.2.10 2.3.1 2.3.8 2.4.1
pymupdf 1.21.0 1.23.5 1.24.11 1.24.11 1.24.11
pyodbc 4.0.35 5.0.0 5.2.0 5.3.0 5.4.0
pyogrio 0.5.0 0.7.0 0.10.0 0.12.0 0.13.0
pyproj 3.4.0 3.6.1 3.7.0 3.7.2 3.8.0
pyroaring 0.3.4 0.4.3 1.0.0 1.0.4 1.2.0
python-calamine 0.0.4 0.1.4 0.2.2 0.5.0 0.9.0
python-snappy 0.7.0 0.7.0 0.7.0 0.7.0 0.7.0
pywavelets 1.4.1 1.5.0 1.7.0 1.9.0 1.10.0
pyzmq 23.2.1 25.1.1 26.1.0 27.0.0 27.0.0
rasterio 1.3.3 1.3.8 1.3.11 1.4.4 1.5.1
regex 2022.9.11 2023.10.3 2024.9.11 2025.7.29 2026.9.3
reportlab 3.6.12 4.0.0 4.0.0 4.0.0 4.0.0
rpds-py 0.1.0 0.1.0 0.19.1 0.26.0 2026.5.1
ruamel-yaml-clib 0.2.7 0.2.8 0.2.11 0.2.15 -
safetensors 0.2.6 0.4.0 0.4.2 0.5.0 0.5.0
scikit-image 0.20.0 0.22.0 0.25.0 0.26.0 -
scikit-learn 1.1.3 1.3.1 1.5.2 1.7.2 1.9.1
scipy 1.9.2 1.11.2 1.14.1 1.16.1 1.18.1
sentencepiece 0.1.98 0.2.0 0.2.1 0.2.1 0.2.3
shap 0.42.0 0.45.0 0.48.0 0.50.0 0.52.0
shapely 1.8.5 2.0.2 2.0.6 2.1.2 2.2.0
snowflake-connector-python 3.0.0 3.7.0 3.14.1 4.4.0 5.2.0
spacy 3.4.2 3.7.0 3.8.7 3.8.10 3.8.17
srsly 2.4.5 2.4.8 2.5.0 2.5.2 2.5.5
statsmodels 0.13.3 0.14.0 0.14.3 0.14.5 0.15.0
tensorflow 2.12.0 2.16.1 2.20.0 2.22.0 -
thinc 8.1.5 8.2.1 8.3.6 8.3.9 10.0.0
tiktoken 0.1.1 0.5.2 0.8.0 0.12.0 0.14.0
time-machine 2.8.1 2.12.0 2.15.0 2.17.0 3.4.0
tokenizers 0.13.2 0.14.0 0.20.2 0.21.0 0.21.0
torch 1.13.0 2.2.0 2.5.0 2.9.0 2.15.0
torchvision 0.15.1 0.17.0 0.21.0 0.24.0 0.29.2
ujson 5.5.0 5.8.0 5.10.0 5.11.0 6.0.0
uvloop 0.17.0 0.18.0 0.21.0 0.22.1 0.23.0
watchfiles 0.15.0 0.15.0 0.15.0 1.1.0 1.2.0
xmlsec 1.3.14 1.3.14 1.3.16 1.3.17 1.3.18
xxhash 3.2.0 3.4.1 3.4.2 3.4.2 3.8.2
yarl 1.8.2 1.9.3 1.9.3 1.9.3 1.9.3
zopfli 0.2.2 0.2.3 0.2.3 0.3.0 0.4.0
zstandard 0.19.0 0.22.0 0.23.0 0.24.0 0.26.0
"""
SINCE = {name: versions for name, *versions in (line.split() for line in TABLE.strip().splitlines())}
THROUGH = {"pydantic": ("pydantic-core", "2")}     # takes exactly one version of the other, since its version 2; what is older has no compiled part
COMPILED = {"mysqlclient", "psycopg-c", "psycopg2", "pycrypto", "uwsgi"}    # published as source alone, whatever the version


def name_of(package: str) -> str:
    """The name as PyPI writes it: `Flask_SQLAlchemy` and `flask-sqlalchemy` are one."""
    return re.sub(r"[-_.]+", "-", package).lower()


def order(version: str) -> tuple[int, ...]:
    m = re.match(r"\d+(?:\.\d+)*", version)
    numbers = [int(n) for n in m.group().split(".")] if m else []
    while numbers and not numbers[-1]:
        numbers.pop()
    return tuple(numbers)


def missing(pins: dict[str, str], minor: int) -> list[str]:
    """The pinned packages that are not there ready made for Python 3.<minor>. `pins`: name to version, "" where any will do: the newest is ready."""
    column = LINES.index(minor)
    return [f"{name} {version}" for name, version in pins.items()
            if version and name in SINCE and order(THROUGH.get(name, ("", "0"))[1]) <= order(version) < _from(SINCE[name][column])]


def _from(version: str) -> tuple[int, ...]:
    return (10 ** 9,) if version == "-" else order(version)              # "-": no version is there for that Python yet


def fitting(pins: dict[str, str], lines: set[int], default: int) -> int:
    """The Python to build with, of those that the project allows: the nearest to the default for which all of its pins are ready made. Where there is
    none, the one that leaves the least to compile, and of equals the oldest: it is the nearest to what they were written for."""
    whole = [x for x in lines if not missing(pins, x)]
    return min(whole, key=lambda x: (abs(x - default), x)) if whole else min(sorted(lines), key=lambda x: len(missing(pins, x)))
