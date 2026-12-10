#pragma once

#ifndef __EXT_OPENSSL_SSL_H__
#define __EXT_OPENSSL_SSL_H__

#include <openssl/ssl.h>
#include <ossl/openssl/ssl.h>

#define OSSL_ASYNC_FD ossl_OSSL_ASYNC_FD

OPENSSL_EXPORT int ext_SSL_get_all_async_fds(SSL* s, OSSL_ASYNC_FD* fds, size_t* numfds);

#ifdef __cplusplus
extern "C" {
#endif

// For each candidate TLS signature scheme, report whether the context can use it for server
// signatures in TLS 1.3. Returns one on success. No certificate or key exchange is performed.
OPENSSL_EXPORT int ext_SSL_CTX_get_shared_signature_algorithms(SSL_CTX* ctx,
                                                               const uint16_t* schemes,
                                                               size_t count, uint8_t* allowed);

#ifdef __cplusplus
}
#endif

#endif
