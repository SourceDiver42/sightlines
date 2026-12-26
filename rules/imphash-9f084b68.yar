rule Sightlines_imphash_9f084b68_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-9f084b68"
        date = "2026-12-23"
        campaign = "imphash-9f084b68"
        family = ""
        hash = "69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-9f084b68.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s2 = "@.themida" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 10679296 and 3 of them
}
