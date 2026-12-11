rule Sightlines_tlsh_2c6aaef8_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2c6aaef8"
        date = "2026-12-09"
        campaign = "tlsh-2c6aaef8"
        family = ""
        hash = "2075bc1baa8fb95e5cdc559de8a7f1d400f74fe0a517b71833d5ad0eb506a39a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2c6aaef8.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\">UTF-8</activeCod" ascii
        $s1 = "{\"app\":\"Document Manager\",\"version\":3,\"window\":{\"width\":1280,\"height\":800,\"fullscreen\":false},\"recen" ascii
        $s2 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s3 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s4 = "  <!-- Enable visual styles (Common Controls 6.0) -->" ascii
        $s5 = "t\":[\"notes.txt\",\"report.docx\",\"table.csv\"],\"settings\":{\"autosave\":true,\"interval\":300,\"theme\":\"light" ascii
        $s6 = "      <!-- Per-Monitor DPI awareness (recommended) -->" ascii
        $s7 = "          name=\"Microsoft.Windows.Common-Controls\"" ascii
        $s8 = "  <!-- Modern Windows settings -->" ascii
        $s9 = "Operation completed successfully" ascii
        $s10 = "Failed to open configuration file" ascii
        $s11 = "          processorArchitecture=\"*\"" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5037824 and 12 of them
}
