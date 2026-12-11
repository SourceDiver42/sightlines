rule Sightlines_tlsh_7d2836cd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7d2836cd"
        date = "2026-12-05"
        campaign = "tlsh-7d2836cd"
        family = ""
        hash = "07a1bde7a083580f1d100ee5d92cf6a0d063c47426b84a241660638b8ea4950b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7d2836cd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "C:/Windows/System32/version.dll.VerQueryValueW" ascii
        $s1 = "C:/Windows/System32/version.dll.GetFileVersionInfoSizeW" ascii
        $s2 = "C:/Windows/System32/version.dll.GetFileVersionInfoW" ascii
        $s3 = " GCC: (GNU) 10-win32 20220113" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 4 of them
}
