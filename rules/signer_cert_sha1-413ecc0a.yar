rule Sightlines_signer_cert_sha1_413ecc0a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-413ecc0a"
        date = "2026-12-24"
        campaign = "signer_cert_sha1-413ecc0a"
        family = ""
        hash = "20150099f08f29714d52137f6d2b9e9799bc031c4f7228912772643d2e634bc3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-413ecc0a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s1 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s2 = "Microsoft Code Signing PCA 20240" ascii
        $s3 = "https://www.microsoft.com 0" ascii
        $s4 = "360322221304Z0W1" ascii
        $s5 = "270415190010Z0t1" ascii
        $s6 = "230217+5075670" ascii
        $s7 = "240808205418Z" ascii
        $s8 = "260416190010Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 23064320 and 9 of them
}
