# Copyright (c) 2026 Nember developers
# Licensed under the Apache License, Version 2.0.
from setuptools import Extension, setup

# keccakf800.c is #included by _emberpow.c, so it is not compiled on its own.
setup(ext_modules=[Extension("emberpow._emberpow", sources=["src/emberpow/_emberpow.c"],
                             depends=["src/emberpow/keccakf800.c"])])
