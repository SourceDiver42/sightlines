rule Sightlines_imphash_9f084b68_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-9f084b68"
        date = "2026-12-08"
        campaign = "imphash-9f084b68"
        family = ""
        hash = "73f7e816098b55ac4ab3341c8472f2ea52fda98597f856767c572c6d07b7b87f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-9f084b68.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s2 = "@.themida" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 10679296 and 3 of them
}
