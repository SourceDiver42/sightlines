rule Sightlines_signer_cert_sha1_6624bc5c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-6624bc5c"
        date = "2026-12-22"
        campaign = "signer_cert_sha1-6624bc5c"
        family = ""
        hash = "0fff505ceb45ea626973f51ff3ed65cbb5a38999dcc51ed44a975621b5b3a842"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-6624bc5c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Yhttp://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Code%20Signing%20PCA%202024.crl0w" ascii
        $s1 = "[http://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Code%20Signing%20PCA%202024.crt0" ascii
        $s2 = "'Microsoft Windows Code Signing PCA 20240" ascii
        $s3 = "Microsoft Corporation100." ascii
        $s4 = "270303195826Z0t1" ascii
        $s5 = "ApiSet Stub DLL" wide
        $s6 = "350623220401Z0_1" ascii
        $s7 = "260305195826Z" ascii
        $s8 = "230865+5069560" ascii
        $s9 = "240808213623Z" ascii
        $s10 = "apisetstub" wide
        $s11 = "_0Oio=NA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
