rule Sightlines_imphash_339c3cf7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-339c3cf7"
        date = "2026-12-11"
        campaign = "imphash-339c3cf7"
        family = ""
        hash = "3930d284f4a5cbad5ef78cd93c0817e3d7c58bec1eee3d5229e873689b993eaa"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-339c3cf7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments" ascii
        $s1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer" ascii
        $s2 = "SOFTWARE\\Policies\\Microsoft\\Windows\\System" ascii
        $s3 = "' -ErrorAction SilentlyContinue;Add-MpPreference -ExclusionProcess '" ascii
        $s4 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s5 = "' -ErrorAction SilentlyContinue;Add-MpPreference -ExclusionExtension '.exe' -ErrorAction SilentlyCon" ascii
        $s6 = "%s\\Microsoft\\Edge\\Application\\msedge.exe" ascii
        $s7 = "random_device::random_device(const std::string&): unsupported token" ascii
        $s8 = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments" ascii
        $s9 = "%s\\BraveSoftware\\Brave-Browser\\Application\\brave.exe" ascii
        $s10 = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" ascii
        $s11 = "random_device::random_device(const std::string&): device not available" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
