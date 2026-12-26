rule Sightlines_imphash_255fcd81_mopsstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-255fcd81"
        date = "2026-12-02"
        campaign = "imphash-255fcd81"
        family = "mopsstealer"
        hash = "06a5cca35b8371da63dd87baa8672f351d4a0771ef95561a8740f490224d874a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-255fcd81.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" wide
        $s1 = "Elevation:Administrator!new:" wide
        $s2 = "%s_%s_tempchunk_%d" ascii
        $s3 = "task_done;" ascii
        $s4 = "createtask" ascii
        $s5 = "closetask" ascii
        $s6 = "T$0HcD$(H" ascii
        $s7 = "T$0HcD$,H" ascii
        $s8 = "lstrcpyA" ascii
        $s9 = "task_id;" ascii
        $s10 = "version;" ascii
        $s11 = "D$@HcL$4" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1073152 and 12 of them
}
