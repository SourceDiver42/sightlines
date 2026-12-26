rule Sightlines_contacted_5834c719_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-5834c719"
        date = "2026-12-11"
        campaign = "contacted-5834c719"
        family = "coinminer"
        hash = "470583e43b58daf94941597753e61bf743809b0ea3d550036f639a386d0fb8b3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-5834c719.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ")/Q1fc8a9OCb7AsC6f/httpsGate?op=stream&id=" ascii
        $s1 = "'/Q1fc8a9OCb7AsC6f/httpsGate?op=poll&id=" ascii
        $s2 = "'/Q1fc8a9OCb7AsC6f/httpsGate?op=data&id=" ascii
        $s3 = "T-compatible key exchange groups were present in `CryptoProvider`'s `kx_groups` field" ascii
        $s4 = "on without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.htm" ascii
        $s5 = "extensionsUnknownHpkeKdfHKDF_SHA256HKDF_SHA384HKDF_SHA512" ascii
        $s6 = "assertion failed: self.next_pre_encrypt_action() != PreEncryptAction::Refuse" ascii
        $s7 = "PEM character encoding errorPEM error in encapsulated textPEM headers disallowed by RFC7468PEM type " ascii
        $s8 = "label invalidPEM length invalidPEM preamble contains invalid data (NUL byte)PEM error in pre-encapsu" ascii
        $s9 = "EndOfEarlyDataHelloRetryRequestServerHelloDoneMessageHashHandshakeMessagePayloadpeer closed connecti" ascii
        $s10 = "CompressionCertificatePayloadTooLargeHandshakePayloadTooLargeInvalidCcsInvalidContentTypeInvalidCert" ascii
        $s11 = "ServerHelloPayloadED25519ED448ServerNameType" ascii
    condition:
        filesize < 3309536 and 12 of them
}
