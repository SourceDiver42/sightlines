rule Sightlines_imphash_a11b0940_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-a11b0940"
        date = "2026-12-03"
        campaign = "imphash-a11b0940"
        family = ""
        hash = "3c3d13da63a50d810a765a4589e44a2a8ad3150993e477ed670bfe230aeb8d3d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-a11b0940.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "D$0H3D$(L9" ascii
        $s1 = "D$8H3D$0L9" ascii
        $s2 = "D$0H3D$(H9" ascii
        $s3 = "D$0H3D$(I" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1564672 and 3 of them
}
