rule Sightlines_signer_cert_sha1_46838c0e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-46838c0e"
        date = "2026-12-24"
        campaign = "signer_cert_sha1-46838c0e"
        family = ""
        hash = "3e1c1d8c5540e45099a501c4bc910222618fc21563644bc9add00ea541b013f9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-46838c0e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "210303183947Z0t1" ascii
        $s1 = "230012+4583850" ascii
        $s2 = "200304183947Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1126176 and 3 of them
}
