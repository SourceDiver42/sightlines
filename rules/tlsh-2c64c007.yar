rule Sightlines_tlsh_2c64c007_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2c64c007"
        date = "2026-11-30"
        campaign = "tlsh-2c64c007"
        family = "mirai"
        hash = "47f72114ab0c5ed3ef41b0abbb6c175d0b64e59abdb2536f42e4c147272da223"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2c64c007.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Negative big numbers are unsupported for OSSL_PARAM_UNSIGNED_INTEGER" ascii
        $s1 = "assertion failed: niv >= 0 && niv <= EVP_MAX_IV_LENGTH" ascii
        $s2 = "X509v3 Subject Alternative Public Key Info" ascii
        $s3 = "OSSL_HTTP_REQ_CTX_set_max_response_hdr_lines" ascii
        $s4 = "X509v3 Acceptable Certification Policies" ascii
        $s5 = "Raw public key untrusted, no trusted keys configured" ascii
        $s6 = "X509v3 Role Specification Certificate Identifier" ascii
        $s7 = "X509v3 Basic Attribute Certificate Constraints" ascii
        $s8 = "X509v3 Attribute Authority Issuing Distribution Point" ascii
        $s9 = "provider=default,fips=no,input=der,structure=type-specific" ascii
        $s10 = "provider=base,fips=no,input=der,structure=type-specific" ascii
        $s11 = "ikm length is :%zu, should be at least %zu" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 8964768 and 12 of them
}
