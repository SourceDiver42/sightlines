rule Sightlines_imphash_ffe16cca_remusstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-ffe16cca"
        date = "2026-12-07"
        campaign = "imphash-ffe16cca"
        family = "remusstealer"
        hash = "147fd3dd7a77d992e97c47939f9c6c8b2be5da37b2a5f153c9d28ac01325f5d3"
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
