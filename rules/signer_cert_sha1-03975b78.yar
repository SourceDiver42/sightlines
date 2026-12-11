rule Sightlines_signer_cert_sha1_03975b78_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-03975b78"
        date = "2026-12-06"
        campaign = "signer_cert_sha1-03975b78"
        family = ""
        hash = "3669e56e99ae3a944fbe7845f0be05aea96a603717e883d56a27dc356f8c2f2c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-03975b78.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " 2001-2021 Python Software Foundation. Copyright " wide
        $s1 = "New Hampshire1" ascii
        $s2 = "Wolfeboro1#0!" ascii
        $s3 = "310107120000Z0r1" ascii
        $s4 = "310106000000Z0H1" ascii
        $s5 = "160107120000Z" ascii
        $s6 = "181218000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6859248 and 6 of them
}
