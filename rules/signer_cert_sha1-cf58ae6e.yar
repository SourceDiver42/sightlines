rule Sightlines_signer_cert_sha1_cf58ae6e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-cf58ae6e"
        date = "2026-12-06"
        campaign = "signer_cert_sha1-cf58ae6e"
        family = ""
        hash = "2acfb6b3649a7f96de3af3c42d26c39908752dcf63aa9f60bd7c7beda4e9f5bd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-cf58ae6e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "240314184328Z0t1" ascii
        $s1 = "230316184328Z" ascii
        $s2 = "230012+5005170" ascii
        $s3 = "c8LCaIJo" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2154368 and 4 of them
}
