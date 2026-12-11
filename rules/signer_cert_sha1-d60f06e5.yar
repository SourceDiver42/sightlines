rule Sightlines_signer_cert_sha1_d60f06e5_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-d60f06e5"
        date = "2026-12-06"
        campaign = "signer_cert_sha1-d60f06e5"
        family = ""
        hash = "026b06c24a39e35a047e5381e5cfc77f9c612a3d9fbeb830e752605e12dc444e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-d60f06e5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "240314184329Z0t1" ascii
        $s1 = "230316184329Z" ascii
        $s2 = "230012+5005160" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2706192 and 3 of them
}
