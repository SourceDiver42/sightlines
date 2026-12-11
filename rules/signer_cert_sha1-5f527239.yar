rule Sightlines_signer_cert_sha1_5f527239_plugx
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-5f527239"
        date = "2026-12-08"
        campaign = "signer_cert_sha1-5f527239"
        family = "plugx"
        hash = "255e4c5b81ddabc02455b7b4560e168b4064e63ec3721230201d1a7928c9f158"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-5f527239.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "330314235959Z0L1" ascii
        $s1 = "SVWjA_jZ+" ascii
        $s2 = "SVjA[jZ^+" ascii
        $s3 = "220329000000Z" ascii
        $s4 = "uBjAYjZ+" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 4657088 and 5 of them
}
