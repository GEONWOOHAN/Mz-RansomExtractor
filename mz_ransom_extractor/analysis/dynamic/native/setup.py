"""
Build script for AES scanner C++ extension module.

Usage:
    python setup.py build_ext --inplace
"""

from setuptools import setup, Extension
from pybind11.setup_helpers import Pybind11Extension, build_ext
import sys
import os

# Force Visual Studio detection
os.environ['DISTUTILS_USE_SDK'] = '1'
os.environ['MSSdk'] = '1'

__version__ = "0.0.1"

# C++ Extension
ext_modules = [
    Pybind11Extension(
        "aes_scanner_native",
        ["aes_scanner.cpp"],
        # Optimization flags
        extra_compile_args=[
            "-O3",              # Maximum optimization
            "-std=c++11",       # C++11 standard
            "-march=native",    # Optimize for current CPU
        ] if sys.platform != "win32" else [
            "/O2",              # Windows optimization
            "/std:c++14",       # C++14 on Windows
        ],
        define_macros=[("VERSION_INFO", __version__)],
    ),
]

setup(
    name="aes_scanner_native",
    version=__version__,
    author="RansomExtractor Team",
    description="Native C++ AES key scanner",
    long_description="",
    ext_modules=ext_modules,
    cmdclass={"build_ext": build_ext},
    zip_safe=False,
    python_requires=">=3.7",
)
