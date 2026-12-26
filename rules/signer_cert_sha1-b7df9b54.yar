rule Sightlines_signer_cert_sha1_b7df9b54_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-b7df9b54"
        date = "2026-12-11"
        campaign = "signer_cert_sha1-b7df9b54"
        family = ""
        hash = "2467c018558bfb8b7a39aa8cd635c883ba2b09b3f5dd170fec31521c6cf9f3e4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-b7df9b54.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "-Tencent Technology (Shenzhen) Company Limited1604" ascii
        $s1 = "-Tencent Technology (Shenzhen) Company Limited0" ascii
        $s2 = "Guangdong Province1" ascii
        $s3 = "351125235959Z0B1" ascii
        $s4 = "251017235959Z0" ascii
        $s5 = "Shenzhen1604" ascii
        $s6 = "240926000000Z" ascii
        $s7 = "221018000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 4572352 and 6 of them
}
