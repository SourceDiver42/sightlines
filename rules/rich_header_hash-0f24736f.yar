rule Sightlines_rich_header_hash_0f24736f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-0f24736f"
        date = "2026-12-21"
        campaign = "rich_header_hash-0f24736f"
        family = ""
        hash = "715a9b58de0995d1a08384c522ad9af210e2791aaf8e87a6c07bfe72ebfd2cb5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-0f24736f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "NSIS: nsControl pointer property" wide
        $s1 = "SelectFolderDialog" ascii
        $s2 = "2#222?2F2R2m2s2@3K3o3" ascii
        $s3 = "SelectFileDialog" ascii
        $s4 = "od09O`0Rich8O`0" ascii
        $s5 = "4%4C4I4Z4`4f4m4t4z4" ascii
        $s6 = "8 80868?8E8L8S8x8}8" ascii
        $s7 = "RICHEDIT_CLASS" wide
        $s8 = "@=05O`0llP0=O`0" ascii
        $s9 = "All Files|*.*" wide
        $s10 = "nsDialogs.dll" ascii
        $s11 = "c8O`08O`08O`08Oa0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
