rule Sightlines_signer_cert_sha1_6a8895fd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-6a8895fd"
        date = "2026-12-21"
        campaign = "signer_cert_sha1-6a8895fd"
        family = ""
        hash = "7c31368332db51f0d34561aed4c2ce66c4dcf183bc34ad5fb0ebef2d74bd457b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-6a8895fd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "chttp://www.microsoft.com/pkiops/crl/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.crl" ascii
        $s1 = "ehttp://www.microsoft.com/pkiops/certs/Microsoft%20Windows%20Third%20Party%20Component%20CA%202014.c" ascii
        $s2 = "/Microsoft Windows Third Party Component CA 20140" ascii
        $s3 = "2Microsoft Windows Hardware Compatibility Publisher0" ascii
        $s4 = "(https://www.microsoft.com/en-us/windows 0" ascii
        $s5 = "ExAllocatePoolWithTag" ascii
        $s6 = "ExFreePoolWithTag" ascii
        $s7 = ".kmdfclassbind$a" ascii
        $s8 = ".kmdfclassbind$c" ascii
        $s9 = ".kmdfclassbind$d" ascii
        $s10 = "232147+5081130" ascii
        $s11 = "260513181734Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 9 of them
}
