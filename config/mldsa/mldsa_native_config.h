#pragma once

/* Disable all native/asm backends */
// #define MLD_CONFIG_USE_NATIVE_BACKEND_ARITH

/* No SuperCop */
#define MLD_CONFIG_NO_SUPERCOP

/* No verification API */
#define MLD_CONFIG_NO_VERIFY_API

#include <stdlib.h>

#define MLD_CONFIG_REDUCE_RAM
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *v = (T *)calloc((N), sizeof(T))
#define MLD_CUSTOM_FREE(v, T, N) free(v)
