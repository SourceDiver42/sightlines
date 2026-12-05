rule Sightlines_signer_cert_sha1_16e3e6b2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-16e3e6b2"
        date = "2026-12-04"
        campaign = "signer_cert_sha1-16e3e6b2"
        family = ""
        hash = "1d224c533cf3e4f65a05ef82a9a42636c32e1283c11b1c71529d6d50824d5e70"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-16e3e6b2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "_http://www.microsoft.com/pkiops/crl/Microsoft%20ID%20Verified%20Code%20Signing%20PCA%202021.crl0}" ascii
        $s1 = "Xhttp://www.microsoft.com/pkiops/certs/Microsoft%20ID%20Verified%20CS%20EOC%20CA%2004.crt0T" ascii
        $s2 = "ahttp://www.microsoft.com/pkiops/certs/Microsoft%20ID%20Verified%20Code%20Signing%20PCA%202021.crt0" ascii
        $s3 = "Vhttp://www.microsoft.com/pkiops/crl/Microsoft%20ID%20Verified%20CS%20EOC%20CA%2004.crl0t" ascii
        $s4 = " 2001 Python Software Foundation. Copyright " wide
        $s5 = "\"Microsoft ID Verified CS EOC CA 040" ascii
        $s6 = ".Python 3.15.2 (5e58eaa" wide
        $s7 = "261027072425Z0|1" ascii
        $s8 = "Py_GetConstant" ascii
        $s9 = "310326181131Z0Z1" ascii
        $s10 = "PyModule_Add" ascii
        $s11 = "261024072425Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1507776 and 12 of them
}
