rule Sightlines_signer_cert_sha1_289340ba_acrstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-289340ba"
        date = "2026-12-10"
        campaign = "signer_cert_sha1-289340ba"
        family = "acrstealer"
        hash = "63d0d02df6e466d642b824dc66be6b5a134bf98b26747ffac8ec0d879dc180d7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-289340ba.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "VLC media player0/" ascii
        $s1 = "270608235959Z0C1" ascii
        $s2 = "380118235959Z0W1" ascii
        $s3 = "VideoLAN0" ascii
        $s4 = "VideoLAN1" ascii
        $s5 = "240607000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2100096 and 6 of them
}
