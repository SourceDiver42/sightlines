rule Sightlines_contacted_5582ac8c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-5582ac8c"
        date = "2026-12-10"
        campaign = "contacted-5582ac8c"
        family = ""
        hash = "37663793a968859b501b1b28191f1027f7f8b20e33623e9ab11254b5d2d28f59"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-5582ac8c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii
        $s1 = "GetDiskFreeSpaceExA" ascii
        $s2 = "SetWindowsHookExA" ascii
        $s3 = "MapVirtualKeyA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 7118336 and 4 of them
}
