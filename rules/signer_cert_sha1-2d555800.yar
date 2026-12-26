rule Sightlines_signer_cert_sha1_2d555800_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-2d555800"
        date = "2026-12-20"
        campaign = "signer_cert_sha1-2d555800"
        family = ""
        hash = "3f0c1313bac92a2e20966ff0819ad0d59da93dea23e6d946713bd82367db066c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-2d555800.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "220901183259Z0t1" ascii
        $s1 = "230012+4675970" ascii
        $s2 = "210902183259Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 3563264 and 3 of them
}
