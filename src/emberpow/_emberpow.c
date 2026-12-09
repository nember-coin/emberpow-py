/* Copyright (c) 2026 Nember developers
 * Licensed under the Apache License, Version 2.0.
 *
 * EmberPow light hash for Python: the C version of progpow::hash_no_verify()
 * in the Nember node. It takes the KawPow-style header hash, the 64-bit nonce
 * and the mix hash from a block header and returns the final hash. It does
 * not recompute the mix hash (that needs the 2.5 GB DAG).
 *
 * The Keccak-f[800] permutation is ethash_keccakf800() from ethash
 * (Copyright 2018-2019 Pawel Bylica, Apache-2.0), included unchanged.
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <string.h>

#include "keccakf800.c"

/* "NEMBER-EMBERPOW": the free Keccak state words (Ravencoin: "RAVENCOINKAWPOW"). */
static const uint32_t nember_emberpow[15] = {
    0x4E, 0x45, 0x4D, 0x42, 0x45, 0x52, 0x2D, /* N E M B E R - */
    0x45, 0x4D, 0x42, 0x45, 0x52, 0x50, 0x4F, 0x57, /* E M B E R P O W */
};

static uint32_t load_le32(const unsigned char* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_le32(unsigned char* p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static void emberpow_light_hash(const unsigned char header_hash[32], const unsigned char mix_hash[32],
    uint64_t nonce, unsigned char out[32])
{
    uint32_t state[25];
    uint32_t seed[8];
    int i;

    memset(state, 0, sizeof(state));
    for (i = 0; i < 8; i++)
        state[i] = load_le32(header_hash + 4 * i);
    state[8] = (uint32_t)nonce;
    state[9] = (uint32_t)(nonce >> 32);
    for (i = 10; i < 25; i++)
        state[i] = nember_emberpow[i - 10];
    ethash_keccakf800(state);
    for (i = 0; i < 8; i++)
        seed[i] = state[i];

    memset(state, 0, sizeof(state));
    for (i = 0; i < 8; i++)
        state[i] = seed[i];
    for (i = 8; i < 16; i++)
        state[i] = load_le32(mix_hash + 4 * (i - 8));
    for (i = 16; i < 25; i++)
        state[i] = nember_emberpow[i - 16];
    ethash_keccakf800(state);

    for (i = 0; i < 8; i++)
        store_le32(out + 4 * i, state[i]);
}

static PyObject* py_light_verify(PyObject* self, PyObject* args)
{
    Py_buffer header_hash, mix_hash;
    PyObject* nonce_obj;
    unsigned long long nonce;
    unsigned char out[32];
    (void)self;

    /* "K" would wrap negative or too large numbers silently, so check them. */
    if (!PyArg_ParseTuple(args, "y*y*O!", &header_hash, &mix_hash, &PyLong_Type, &nonce_obj))
        return NULL;
    nonce = PyLong_AsUnsignedLongLong(nonce_obj);
    if (nonce == (unsigned long long)-1 && PyErr_Occurred()) {
        PyBuffer_Release(&header_hash);
        PyBuffer_Release(&mix_hash);
        PyErr_SetString(PyExc_ValueError, "nonce must be a 64-bit unsigned integer");
        return NULL;
    }
    if (header_hash.len != 32 || mix_hash.len != 32) {
        PyBuffer_Release(&header_hash);
        PyBuffer_Release(&mix_hash);
        PyErr_SetString(PyExc_ValueError, "header_hash and mix_hash must be 32 bytes");
        return NULL;
    }
    emberpow_light_hash((const unsigned char*)header_hash.buf, (const unsigned char*)mix_hash.buf,
        (uint64_t)nonce, out);
    PyBuffer_Release(&header_hash);
    PyBuffer_Release(&mix_hash);
    return PyBytes_FromStringAndSize((const char*)out, 32);
}

static PyMethodDef methods[] = {
    {"light_verify", py_light_verify, METH_VARARGS,
        "light_verify(header_hash, mix_hash, nonce) -> 32-byte EmberPow final hash"},
    {NULL, NULL, 0, NULL},
};

/* Multi-phase init. The function keeps no state, so it is safe without the
 * GIL on free-threaded Python (ElectrumX 2 can use that). */
static PyModuleDef_Slot slots[] = {
#ifdef Py_GIL_DISABLED
    {Py_mod_gil, Py_MOD_GIL_NOT_USED},
#endif
    {0, NULL},
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_emberpow", "EmberPow light hash (C)", 0, methods, slots,
    NULL, NULL, NULL,
};

PyMODINIT_FUNC PyInit__emberpow(void)
{
    return PyModuleDef_Init(&module);
}
