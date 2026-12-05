rule Sightlines_imphash_ff5db28e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-ff5db28e"
        date = "2026-11-30"
        campaign = "imphash-ff5db28e"
        family = ""
        hash = "44caf09c49bda5a28f10f8eccbfab273b50946aa45e75e37ec8d6c2914939015"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-ff5db28e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "u4uBu6uLuFu3u@uGuXuFu0uMuDuXuAu7uLuAuXu4u1uAuCuXu@u6u0uDuBu4uEuGu6uFuLu7u" ascii
        $s1 = "uXu-uMuCuXu%u'u:u1uXuLu4uAu7uMu3uFu0u" ascii
        $s2 = "ReflectiveLoader" ascii
        $s3 = "svcbroker.dll" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 4 of them
}
