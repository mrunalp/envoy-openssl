#include <openssl/ssl.h>
#include <ossl.h>

static void freefunc(void* parent, void* ptr, CRYPTO_EX_DATA* ad, int idx, long argl, void* argp) {
  delete[] static_cast<uint16_t*>(ptr);
}

// SSL_get0_peer_verify_algorithms sets |*out_sigalgs| to an array containing
// the signature algorithms the peer is able to verify. It returns the length of
// the array. Note these values are only sent starting TLS 1.2 and only
// mandatory starting TLS 1.3. If not sent, the empty array is returned. For the
// historical client certificate types list, see |SSL_get0_certificate_types|.
//
// The behavior of this function is undefined except during the callbacks set by
// by |SSL_CTX_set_cert_cb| and |SSL_CTX_set_client_cert_cb| or when the
// handshake is paused because of them.
//
// Each value returned in out_sigalgs is one of BoringSSL's SSL_SIGN_*
// constants, defined in <openssl/ssl.h>:
//

// In order to return an array, via the out_sigalsgs parameter, without it
// leaking, we associate it the SSL object via the extdata mechanism. That way,
// it either gets deleted in this function when replacing it with a new value,
// or when the SSL object gets freed, via the freefunc callback.
OPENSSL_EXPORT size_t SSL_get0_peer_verify_algorithms(const SSL* ssl,
                                                      const uint16_t** out_sigalgs) {
  // Allocate a new "exdata" index for holding on to return arrays
  static const int exindex = ossl_CRYPTO_get_ex_new_index(ossl_CRYPTO_EX_INDEX_SSL, 0, nullptr,
                                                          nullptr, nullptr, freefunc);

  // Delete the previous sigalgs array if there is one from a previous call
  uint16_t* oldsigalgs =
      static_cast<uint16_t*>(ossl_SSL_get_ex_data(const_cast<SSL*>(ssl), exindex));
  if (oldsigalgs) {
    if (ossl_SSL_set_ex_data(const_cast<SSL*>(ssl), exindex, nullptr) == 0) {
      return 0;
    }
    delete[] oldsigalgs;
  }

  // Calling with a zero idx and nulls will return the count
  int nsigalgs = ossl.ossl_SSL_get_sigalgs(const_cast<SSL*>(ssl), 0, nullptr, nullptr, nullptr,
                                           nullptr, nullptr);

  // Allocate the result array
  uint16_t* sigalgs = new uint16_t[nsigalgs];

  // Put the array into the SSL's exdata so it won't leak
  if (ossl_SSL_set_ex_data(const_cast<SSL*>(ssl), exindex, sigalgs) == 0) {
    delete[] sigalgs;
    return 0;
  }

  for (int i = 0; i < nsigalgs; i++) {
    unsigned char signature, hash;
    if (ossl_SSL_get_sigalgs(const_cast<SSL*>(ssl), i, nullptr, nullptr, nullptr, &signature,
                             &hash) == 0) {
      return 0;
    }
    // OpenSSL exposes the two wire bytes even for TLS 1.3 schemes without a separate hash.
    sigalgs[i] = static_cast<uint16_t>((hash << 8) | signature);
  }

  *out_sigalgs = sigalgs;

  return nsigalgs;
}
