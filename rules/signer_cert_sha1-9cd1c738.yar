rule Sightlines_signer_cert_sha1_9cd1c738_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-9cd1c738"
        date = "2026-12-04"
        campaign = "signer_cert_sha1-9cd1c738"
        family = ""
        hash = "0109e6b251ab56b80f6c02a51a92f03f44a9b1ad410f2cf3cf6b7dd6543139a9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-9cd1c738.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Yhttp://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Code%20Signing%20PCA%202024.crl0w" ascii
        $s1 = "[http://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Code%20Signing%20PCA%202024.crt0" ascii
        $s2 = "'Microsoft Windows Code Signing PCA 20240" ascii
        $s3 = "Microsoft Corporation100." ascii
        $s4 = "270303195854Z0g1" ascii
        $s5 = "350623220401Z0_1" ascii
        $s6 = "260305195854Z" ascii
        $s7 = "471322+5071050" ascii
        $s8 = "240808213623Z" ascii
        $s9 = "8\"t H9}gt" ascii
        $s10 = "= LEDuCH" ascii
        $s11 = "_0Oio=NA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2713280 and 12 of them
}
