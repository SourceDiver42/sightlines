rule Sightlines_rich_header_hash_9f16ab86_wannacry
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-9f16ab86"
        date = "2026-12-08"
        campaign = "rich_header_hash-9f16ab86"
        family = "wannacry"
        hash = "3d5271e6779a74fc997032436d0e3a5833d2f950600234fa70d8416a93af8be6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-9f16ab86.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "lMzD/5HeW^M}#}" ascii
        $s1 = "`Uv1J0oZ[MqI" ascii
        $s2 = "lD.yn)U_7<9C" ascii
        $s3 = "BqZ=(JjQ:cS" ascii
        $s4 = "]p,-WTj6Bg(" ascii
        $s5 = "fg|tLRKVj`Q" ascii
        $s6 = "{82O~\"ZLTl^" ascii
        $s7 = ")FD~p5PgPl{" ascii
        $s8 = "Q8-8|NKLcP%" ascii
        $s9 = "_-TPsPUv: V" ascii
        $s10 = "wz1JV+U^uV " ascii
        $s11 = " +nW]$JpA7" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 4123876 and 10 of them
}
