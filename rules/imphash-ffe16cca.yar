rule Sightlines_imphash_ffe16cca_remusstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-ffe16cca"
        date = "2026-12-03"
        campaign = "imphash-ffe16cca"
        family = "remusstealer"
        hash = "4b615c52541b586a6903ef025b7ccdc91e2759decd79ab4324d12b7ec2889ab1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-ffe16cca.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    <application><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application>" ascii
        $s1 = "    <windowsSettings><dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</d" ascii
        $s2 = "    <security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></re" ascii
        $s3 = "questedPrivileges></security>" ascii
        $s4 = "piAware></windowsSettings>" ascii
        $s5 = "EnumResourceNamesA" ascii
        $s6 = "FindResourceExA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 7 of them
}
