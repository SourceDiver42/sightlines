rule Sightlines_signer_cert_sha1_0ec7ac4b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-0ec7ac4b"
        date = "2026-12-07"
        campaign = "signer_cert_sha1-0ec7ac4b"
        family = ""
        hash = "0d4f124b2d6622d276d777f7106972219f9b310edb5df8149c253da7c013d6d8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-0ec7ac4b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "_http://www.microsoft.com/pkiops/crl/Microsoft%20ID%20Verified%20Code%20Signing%20PCA%202021.crl0}" ascii
        $s1 = "Xhttp://www.microsoft.com/pkiops/certs/Microsoft%20ID%20Verified%20CS%20EOC%20CA%2004.crt0T" ascii
        $s2 = "ahttp://www.microsoft.com/pkiops/certs/Microsoft%20ID%20Verified%20Code%20Signing%20PCA%202021.crt0" ascii
        $s3 = "Vhttp://www.microsoft.com/pkiops/crl/Microsoft%20ID%20Verified%20CS%20EOC%20CA%2004.crl0t" ascii
        $s4 = "\"Microsoft ID Verified CS EOC CA 040" ascii
        $s5 = "260612073458Z0|1" ascii
        $s6 = "260609073458Z" ascii
        $s7 = "310326181131Z0Z1" ascii
        $s8 = "260326181131Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 13557184 and 9 of them
}
