rule Sightlines_signer_cert_sha1_28ccb447_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-28ccb447"
        date = "2026-12-06"
        campaign = "signer_cert_sha1-28ccb447"
        family = ""
        hash = "0fdc044e6e6be34d0654bc7858e10d022bd8c115c16cdd157184aca08715e45b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-28ccb447.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "380114235959Z0i1" ascii
        $s1 = "360903235959Z0c1" ascii
        $s2 = "250604000000Z" ascii
        $s3 = "250507000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 22112224 and 4 of them
}
