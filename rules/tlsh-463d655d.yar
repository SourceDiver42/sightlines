rule Sightlines_tlsh_463d655d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-463d655d"
        date = "2026-12-23"
        campaign = "tlsh-463d655d"
        family = ""
        hash = "9cd0777a512fedaab15c431661076017715b99eba96188c4d1c01f943861ee04"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-463d655d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "S-1-5-21-3179391453-2675585272-2993820367-500" wide
        $s1 = "71313d6375267365742071323d726c26736574206a323d2554454d50250d0a0d0a7374617274202222202225683125256832" wide
        $s2 = "system32" ascii
    condition:
        filesize < 1048576 and 3 of them
}
