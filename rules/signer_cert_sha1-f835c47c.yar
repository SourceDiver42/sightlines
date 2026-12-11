rule Sightlines_signer_cert_sha1_f835c47c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-f835c47c"
        date = "2026-12-06"
        campaign = "signer_cert_sha1-f835c47c"
        family = ""
        hash = "065d3a16b418dfe5647c56c8a1787ac540b13299bdf35f69e9980525804cb9ab"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-f835c47c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ")Microsoft 3rd Party Application Component0" ascii
        $s1 = "240915234538Z0" ascii
        $s2 = "231522+5011480" ascii
        $s3 = "230713234538Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 3771504 and 4 of them
}
