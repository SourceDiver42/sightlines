rule Sightlines_rich_header_hash_2869ca68_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-2869ca68"
        date = "2026-12-08"
        campaign = "rich_header_hash-2869ca68"
        family = ""
        hash = "0154a4c839520e6c0fc8d51caa7bee48cb89e784202449d82bef1ed0013a1339"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-2869ca68.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SkinH_SetWindowMovable" ascii
        $s1 = "SkinSharp GUI Toolkit" wide
        $s2 = "SkinH_SetWindowAlpha" ascii
        $s3 = "SkinH_SetTitleMenuBar" ascii
        $s4 = "DTPicker20WndClass" ascii
        $s5 = "TVCLValueListEditor" ascii
        $s6 = "SkinH_SetBackColor" ascii
        $s7 = "SkinH_SetMenuAlpha" ascii
        $s8 = "SkinH_AttachResEx" ascii
        $s9 = "SysDateTimePick32" ascii
        $s10 = "SetWindowsHookExA" ascii
        $s11 = "SkinH_SetForeColor" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
