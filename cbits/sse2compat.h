#ifndef SCRYPT_SSE2COMPAT_H
#define SCRYPT_SSE2COMPAT_H

/* Use the SSE2 intrinsics on x86, and GCC/Clang vectors on other targets. */
#if defined(__SSE2__)
#include <emmintrin.h>
#else
#include <stdint.h>
typedef uint32_t __m128i __attribute__((vector_size(16), may_alias));
#define _mm_add_epi32(a, b) ((a) + (b))
#define _mm_xor_si128(a, b) ((a) ^ (b))
#define _mm_slli_epi32(a, n) ((a) << (n))
#define _mm_srli_epi32(a, n) ((a) >> (n))
#define _mm_shuffle_epi32(a, m) \
	((__m128i){(a)[(m) & 3], (a)[((m) >> 2) & 3], \
	    (a)[((m) >> 4) & 3], (a)[((m) >> 6) & 3]})
#endif

#endif
