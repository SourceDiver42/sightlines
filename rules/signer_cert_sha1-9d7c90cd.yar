rule Sightlines_signer_cert_sha1_9d7c90cd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-9d7c90cd"
        date = "2026-12-23"
        campaign = "signer_cert_sha1-9d7c90cd"
        family = ""
        hash = "1ae5f30a0e81927d8c315bffee5358e37981df3b80b91ea998385c5521e112c8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-9d7c90cd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "http://www.gendigital.com 0/" ascii
        $s1 = "Gen Digital Inc.0" ascii
        $s2 = "Gen Digital Inc.1" ascii
        $s3 = "370624235959Z0r1" ascii
        $s4 = "280610235959Z0U1" ascii
        $s5 = "Greater London1" ascii
        $s6 = "410324235959Z0U1" ascii
        $s7 = "380118235959Z0V1" ascii
        $s8 = "380118235959Z0W1" ascii
        $s9 = "Ly<j}bx^H" ascii
        $s10 = "ProductId" wide
        $s11 = "250611000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 16222528 and 12 of them
}
