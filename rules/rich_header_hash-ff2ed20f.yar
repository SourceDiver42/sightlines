rule Sightlines_rich_header_hash_ff2ed20f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-ff2ed20f"
        date = "2026-12-03"
        campaign = "rich_header_hash-ff2ed20f"
        family = ""
        hash = "33963a2755b4c09635da740e3f4428a59a90f7cf03da021721f2c94cef8bbe71"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-ff2ed20f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"X86\" name=\"7zS.sfx.exe\" type=\"win32\"/>" ascii
        $s1 = "<supportedOS Id=\"{1f676c76-80e1-4239-95bb-83d0f6d0da78}\"/>" ascii
        $s2 = "<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware>" ascii
        $s3 = "<supportedOS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"/>" ascii
        $s4 = "<supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>" ascii
        $s5 = "<supportedOS Id=\"{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}\"/>" ascii
        $s6 = "<supportedOS Id=\"{e2011457-1546-43c5-a5fe-008deee3d3f0}\"/>" ascii
        $s7 = "<description>7-Zip Self-extracting Archive v18.05</description>" ascii
        $s8 = "<application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings>" ascii
        $s9 = "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">" ascii
        $s10 = "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s11 = "<requestedPrivileges><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2219008 and 12 of them
}
