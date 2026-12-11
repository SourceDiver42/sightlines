rule Sightlines_imphash_ff5db28e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-ff5db28e"
        date = "2026-12-10"
        campaign = "imphash-ff5db28e"
        family = ""
        hash = "2358be81e7243b825e8b4a0c2ea0766abb9fc930834b8ef9b082052acd44177f"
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
