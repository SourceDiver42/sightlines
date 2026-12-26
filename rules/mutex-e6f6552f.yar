rule Sightlines_mutex_e6f6552f_vidar
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign mutex-e6f6552f"
        date = "2026-12-10"
        campaign = "mutex-e6f6552f"
        family = "vidar"
        hash = "7060be46bd4a96578a329924a3771ba8b697e419655e8fc1ad0a344c4c1d7f9c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/mutex-e6f6552f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "nWry }wT'9" ascii
        $s1 = "Tuvg-qqcF-" ascii
        $s2 = "B!z1n9{:j" ascii
        $s3 = "%3=)54bX5" ascii
        $s4 = "#p6Yq%q(v" ascii
        $s5 = "DILDDLV}HZ" ascii
        $s6 = ".bruRb`C" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1351754 and 7 of them
}
