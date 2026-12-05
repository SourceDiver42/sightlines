rule Sightlines_contacted_652b9231_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-652b9231"
        date = "2026-11-30"
        campaign = "contacted-652b9231"
        family = ""
        hash = "7eda1844e95b1b87c08fca3a0bcdc1a9a1dc614724d65af6f9560f5fa2c60090"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-652b9231.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    <supportedOS Id=\"{1f676c76-80e1-4239-95bb-83d0f6d0da78}\"/>" ascii
        $s1 = "<asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">" ascii
        $s2 = "    <supportedOS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"/>" ascii
        $s3 = "    <supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>" ascii
        $s4 = "    <supportedOS Id=\"{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}\"/>" ascii
        $s5 = "    <supportedOS Id=\"{e2011457-1546-43c5-a5fe-008deee3d3f0}\"/>" ascii
        $s6 = "  <description>ADOBE APPLICATION Manager</description> " ascii
        $s7 = "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">" ascii
        $s8 = "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s9 = "Copyright 2019 Adobe Inc. All rights reserved." wide
        $s10 = "    <!--The ID below indicates application support for Windows 7 -->" ascii
        $s11 = "    <!--The ID below indicates application support for Windows Vista -->" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 9118608 and 12 of them
}
