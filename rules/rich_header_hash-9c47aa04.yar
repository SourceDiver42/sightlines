rule Sightlines_rich_header_hash_9c47aa04_adwarepcacceleratepro
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-9c47aa04"
        date = "2026-12-08"
        campaign = "rich_header_hash-9c47aa04"
        family = "adwarepcacceleratepro"
        hash = "5342e5babe95d0adaa2e76a8eb355f710907156398bdb23c3cab1f046640e724"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-9c47aa04.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "><supportedOS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"/><supportedOS Id=\"{e2011457-1546-43c5-a5fe" ascii
        $s1 = "llsoft.NSIS.exehead\" type=\"win32\"/><description>Nullsoft Install System v2.46</description><dependen" ascii
        $s2 = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:as" ascii
        $s3 = "Assembly></dependency><trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivil" ascii
        $s4 = "m.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"X86\" name=\"Nu" ascii
        $s5 = "cy><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" versio" ascii
        $s6 = "/security></trustInfo><compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application" ascii
        $s7 = "-008deee3d3f0}\"/></application></compatibility></assembly>" ascii
        $s8 = "eges><requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"/></requestedPrivileges><" ascii
        $s9 = "\\Microsoft\\Internet Explorer\\Quick Launch" ascii
        $s10 = "Installer integrity check has failed. Common causes include" ascii
        $s11 = "Error writing temporary file. Make sure your temp folder is valid." ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 12461864 and 12 of them
}
