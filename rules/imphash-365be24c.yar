rule Sightlines_imphash_365be24c_mopsstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-365be24c"
        date = "2026-12-02"
        campaign = "imphash-365be24c"
        family = "mopsstealer"
        hash = "19170d7e89bfe7a5841dedd4ad74b79eddacd96169358ed9e71f0ff4502b77c3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-365be24c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Please run with administrator rights!!!" ascii
        $s1 = "cmd.exe /C " ascii
        $s2 = "lstrcpyA" ascii
        $s3 = "lstrcatA" ascii
        $s4 = "D$XH;D$8" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1633280 and 5 of them
}
