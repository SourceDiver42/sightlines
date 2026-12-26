rule Sightlines_signer_cert_sha1_6f6e6fc7_asyncrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-6f6e6fc7"
        date = "2026-12-09"
        campaign = "signer_cert_sha1-6f6e6fc7"
        family = "asyncrat"
        hash = "2509edaea64d4ed9e9993b80fa370f431f37117401ef77cf367533a31b82c180"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-6f6e6fc7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "fhttp://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Production%20PCA%202026%20RSA2048-SHA256." ascii
        $s1 = "hhttp://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Production%20PCA%202026%20RSA2048-SHA25" ascii
        $s2 = "Ihttp://www.microsoft.com/pkiops/crl/Windows%20Production%20PCA%202023.crl0g" ascii
        $s3 = "4Microsoft Windows Production PCA 2026 RSA2048-SHA256" ascii
        $s4 = "Khttp://www.microsoft.com/pkiops/certs/Windows%20Production%20PCA%202023.crt0" ascii
        $s5 = "Windows Production PCA 20230" ascii
        $s6 = "Microsoft Corporation1$0\"" ascii
        $s7 = "Microsoft Corporation1=0;" ascii
        $s8 = "Microsoft Windows0" ascii
        $s9 = "270805174920Z0p1" ascii
        $s10 = "350613184415Z0S1" ascii
        $s11 = "270617184012Z0p1" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8004408 and 12 of them
}
