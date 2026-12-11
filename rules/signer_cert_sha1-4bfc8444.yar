rule Sightlines_signer_cert_sha1_4bfc8444_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-4bfc8444"
        date = "2026-12-10"
        campaign = "signer_cert_sha1-4bfc8444"
        family = ""
        hash = "1bb850d3ca9a72ce0b3fe97b04ea3b79870c151065abce56ed2be06edc476c98"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-4bfc8444.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "#NetEase (Hangzhou) Network Co., Ltd1,0*" ascii
        $s1 = "#NetEase (Hangzhou) Network Co., Ltd0" ascii
        $s2 = "Private Organization1" ascii
        $s3 = "91330000788831167A1" ascii
        $s4 = "351125235959Z0B1" ascii
        $s5 = "270828235959Z0" ascii
        $s6 = "240826000000Z" ascii
        $s7 = "240926000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2560880 and 8 of them
}
