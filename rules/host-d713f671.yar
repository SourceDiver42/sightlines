rule Sightlines_host_d713f671_stealc
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-d713f671"
        date = "2026-12-10"
        campaign = "host-d713f671"
        family = "stealc"
        hash = "26b8cfc282de951a5ea6fe600633e467ad43482effc2d2c78f317fa14cfcba17"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-d713f671.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" ascii
        $s1 = "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "<requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"></requestedExecutionLevel>" ascii
        $s3 = "      <RunLevel>HighestAvailable</RunLevel>" wide
        $s4 = "LUyvmC2bAcZTKmT7nfPVQiUiB42ogNW1d2" ascii
        $s5 = "0xc25773684abcf92e85d40dd19b3bee0fe0fa53d7" ascii
        $s6 = "1LRn7buj6Aa5zRxq3aQurEzwKR9ERqdFA8" ascii
        $s7 = "- inconsistent onexit begin-end variables" wide
        $s8 = "TFJ9NX9TL2FzF3EJXg6BeocaLiCCLV8PzD" ascii
        $s9 = "http://62.60.226.159/geter/index.php?" ascii
        $s10 = "  <Actions Context=\"LocalSystem\">" wide
        $s11 = "    <Principal id=\"LocalSystem\">" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 4523008 and 12 of them
}
