#include <ext/openssl/ssl.h>
#include <openssl/bytestring.h>
#include <ossl.h>
#include <ossl/openssl/core_names.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

// A ClientHello can offer a group without generating a key for it (RFC 8446, section 4.2.8).
// Configure the private probe with the same groups it offers, independently of system_default.
struct Groups {
  std::string names;
  std::vector<uint16_t> ids;
};

int addGroup(const ossl_OSSL_PARAM params[], void* arg) {
  const auto* param = ossl.ossl_OSSL_PARAM_locate_const(params, ossl_OSSL_CAPABILITY_TLS_GROUP_ID);
  unsigned int id;
  if (param == nullptr || !ossl.ossl_OSSL_PARAM_get_uint(param, &id) || id > UINT16_MAX) {
    return 0;
  }
  auto& groups = *static_cast<Groups*>(arg);
  if (std::find(groups.ids.begin(), groups.ids.end(), id) == groups.ids.end()) {
    const auto* name =
        ossl.ossl_OSSL_PARAM_locate_const(params, ossl_OSSL_CAPABILITY_TLS_GROUP_NAME);
    const char* group_name = nullptr;
    if (!name || !ossl.ossl_OSSL_PARAM_get_utf8_string_ptr(name, &group_name)) {
      return 0;
    }
    groups.ids.push_back(static_cast<uint16_t>(id));
    if (!groups.names.empty()) {
      groups.names += ':';
    }
    groups.names += '?';
    groups.names += group_name;
  }
  return 1;
}

int providerGroups(ossl_OSSL_PROVIDER* provider, void* arg) {
  ossl.ossl_OSSL_PROVIDER_get_capabilities(provider, "TLS-GROUP", addGroup, arg);
  return 1;
}

bool putAlgorithms(CBB* parent, uint16_t type, const uint16_t* values, size_t count) {
  CBB extension, list;
  if (!CBB_add_u16(parent, type) || !CBB_add_u16_length_prefixed(parent, &extension) ||
      !CBB_add_u16_length_prefixed(&extension, &list)) {
    return false;
  }
  for (size_t i = 0; i < count; ++i) {
    if (!CBB_add_u16(&list, values[i])) {
      return false;
    }
  }
  return CBB_flush(parent);
}

bool makePolicyHello(SSL* ssl, const uint16_t* schemes, size_t count, CBB* record) {
  Groups groups;
  if (!ossl.ossl_OSSL_PROVIDER_do_all(nullptr, providerGroups, &groups) ||
      !SSL_set1_curves_list(ssl, groups.names.c_str())) {
    return false;
  }
  static constexpr uint8_t random_and_empty_session_id[33] = {};
  CBB handshake, hello, ciphers, extensions;
  if (!CBB_add_u8(record, ossl_SSL3_RT_HANDSHAKE) || !CBB_add_u16(record, TLS1_2_VERSION) ||
      !CBB_add_u16_length_prefixed(record, &handshake) ||
      !CBB_add_u8(&handshake, ossl_SSL3_MT_CLIENT_HELLO) ||
      !CBB_add_u24_length_prefixed(&handshake, &hello) || !CBB_add_u16(&hello, TLS1_2_VERSION) ||
      !CBB_add_bytes(&hello, random_and_empty_session_id, sizeof(random_and_empty_session_id)) ||
      !CBB_add_u16_length_prefixed(&hello, &ciphers)) {
    return false;
  }
  auto* enabled = SSL_get_ciphers(ssl);
  for (size_t i = 0; i < sk_SSL_CIPHER_num(enabled); ++i) {
    if (!CBB_add_u16(&ciphers,
                     static_cast<uint16_t>(SSL_CIPHER_get_id(sk_SSL_CIPHER_value(enabled, i))))) {
      return false;
    }
  }
  static constexpr uint8_t versions[] = {0, TLSEXT_TYPE_supported_versions, 0, 3, 2, 3, 4};
  static constexpr uint8_t empty_key_share[] = {0, ossl_TLSEXT_TYPE_key_share, 0, 2, 0, 0};
  return CBB_add_u8(&hello, 1) && CBB_add_u8(&hello, 0) &&
         CBB_add_u16_length_prefixed(&hello, &extensions) &&
         CBB_add_bytes(&extensions, versions, sizeof(versions)) &&
         putAlgorithms(&extensions, TLSEXT_TYPE_supported_groups, groups.ids.data(),
                       groups.ids.size()) &&
         CBB_add_bytes(&extensions, empty_key_share, sizeof(empty_key_share)) &&
         putAlgorithms(&extensions, TLSEXT_TYPE_signature_algorithms, schemes, count) &&
         CBB_flush(record);
}

} // namespace

int ext_SSL_CTX_get_shared_signature_algorithms(SSL_CTX* listener, const uint16_t* schemes,
                                                size_t count, uint8_t* allowed) {
  if (count == 0) {
    return 1;
  }
  bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_method()));
  if (!ctx || !SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) ||
      !SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) ||
      !ossl.ossl_SSL_CTX_set_ciphersuites(ctx.get(), ossl.ossl_OSSL_default_ciphersuites())) {
    return 0;
  }
  // The probe only parses a local ClientHello. Use the listener's security policy when
  // OpenSSL computes the shared signatures, after it has processed the transport parameters.
  ossl.ossl_SSL_CTX_clear_options(ctx.get(), ossl_SSL_OP_NO_TLSv1_3);
  ossl.ossl_SSL_CTX_set_security_level(ctx.get(), 0);
  auto adopt_policy = [](SSL* ssl, int*, void* arg) {
    if (!SSL_set_SSL_CTX(ssl, static_cast<SSL_CTX*>(arg))) {
      return ossl_SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    SSL_set_cert_cb(ssl, [](SSL*, void*) { return -1; }, nullptr);
    return ossl_SSL_TLSEXT_ERR_OK;
  };
  if (!ossl.ossl_SSL_CTX_set_tlsext_servername_callback(ctx.get(), +adopt_policy) ||
      !ossl.ossl_SSL_CTX_set_tlsext_servername_arg(ctx.get(), listener)) {
    return 0;
  }
  bssl::UniquePtr<SSL> server(SSL_new(ctx.get()));
  bssl::UniquePtr<BIO> input(BIO_new(BIO_s_mem())), output(BIO_new(BIO_s_mem()));
  bssl::ScopedCBB hello;
  if (!server || !input || !output || !CBB_init(hello.get(), 256) ||
      !makePolicyHello(server.get(), schemes, count, hello.get()) ||
      BIO_write(input.get(), CBB_data(hello.get()), CBB_len(hello.get())) !=
          static_cast<int>(CBB_len(hello.get()))) {
    return 0;
  }
  SSL_set_bio(server.get(), input.release(), output.release());
  const int rc = ossl.ossl_SSL_accept(server.get());
  const int ssl_error = ossl.ossl_SSL_get_error(server.get(), rc);
  std::fill_n(allowed, count, 0);
  if (ssl_error != ossl_SSL_ERROR_WANT_X509_LOOKUP) {
    // OpenSSL reports an empty intersection as a handshake failure.
    const auto error = ossl.ossl_ERR_peek_last_error();
    if (ssl_error == ossl_SSL_ERROR_SSL && ossl_ERR_GET_LIB(error) == ossl_ERR_LIB_SSL &&
        ossl_ERR_GET_REASON(error) == ossl_SSL_R_NO_SHARED_SIGNATURE_ALGORITHMS) {
      ossl.ossl_ERR_clear_error();
      return 1;
    }
    return 0;
  }
  unsigned char low, high;
  for (int i = 0;
       ossl.ossl_SSL_get_shared_sigalgs(server.get(), i, nullptr, nullptr, nullptr, &low, &high);
       ++i) {
    const auto scheme = static_cast<uint16_t>((high << 8) | low);
    for (size_t j = 0; j < count; ++j) {
      allowed[j] |= schemes[j] == scheme;
    }
  }
  return 1;
}
