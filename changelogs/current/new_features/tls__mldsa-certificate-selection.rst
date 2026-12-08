A listener with :ref:`multiple certificates <arch_overview_ssl_cert_select>` now selects an ML-DSA
(post-quantum) certificate when the TLS 1.3 client offers its signature algorithm and the listener permits it,
preferring it over ECDSA and RSA certificates. An ML-DSA certificate is no longer selected for a client that does
not support it if another certificate matches. This behavior can be reverted by setting the runtime
guard ``envoy.reloadable_features.tls_mldsa_certificate_selection`` to ``false``.
