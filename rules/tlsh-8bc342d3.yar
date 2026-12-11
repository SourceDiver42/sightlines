rule Sightlines_tlsh_8bc342d3_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-8bc342d3"
        date = "2026-12-07"
        campaign = "tlsh-8bc342d3"
        family = ""
        hash = "0c889d7901334c32a370057b97d9153752fb374f9d896d66c20ab6d711f47782"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-8bc342d3.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "X25519+ML-KEM-768 TLS hybrid implementation" ascii
        $s1 = "Negative big numbers are unsupported for OSSL_PARAM_UNSIGNED_INTEGER" ascii
        $s2 = "Key type: 1=AT_KEYEXCHANGE (default), 2=AT_SIGNATURE" ascii
        $s3 = "P-384+ML-KEM-1024 TLS hybrid implementation" ascii
        $s4 = "P-256+ML-KEM-768 TLS hybrid implementation" ascii
        $s5 = "X448+ML-KEM-1024 TLS hybrid implementation" ascii
        $s6 = "assertion failed: niv >= 0 && niv <= EVP_MAX_IV_LENGTH" ascii
        $s7 = "RSA-SM3:sm3WithRSAEncryption:1.2.156.10197.1.504" ascii
        $s8 = "Set list options (1=summary,2=friendly name, 4=full printout, 8=PEM output, 16=XXX, 32=private key i" ascii
        $s9 = "ECDSA-SHA3-256:ecdsa_with_SHA3-256:id-ecdsa-with-sha3-256:2.16.840.1.101.3.4.3.10" ascii
        $s10 = "Set key lookup method (1=substring, 2=friendlyname, 3=container name)" ascii
        $s11 = "RSA-SHA2-256:RSA-SHA256:sha256WithRSAEncryption:1.2.840.113549.1.1.11" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 13809664 and 9 of them
}
