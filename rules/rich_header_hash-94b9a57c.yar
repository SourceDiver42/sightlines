rule Sightlines_rich_header_hash_94b9a57c_defendercontrol
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-94b9a57c"
        date = "2026-12-05"
        campaign = "rich_header_hash-94b9a57c"
        family = "defendercontrol"
        hash = "61ec276bb69e729b7234e5e1e0a09464fa058e8923e8f0ff3bfe683da051ad2b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-94b9a57c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<supportedOS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"/>" ascii
        $s1 = "<supportedOS Id=\"{e2011457-1546-43c5-a5fe-008deee3d3f0}\"/>" ascii
        $s2 = "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">" ascii
        $s3 = "<!--The ID below indicates application support for Windows 7 -->" ascii
        $s4 = "<!--The ID below indicates application support for Windows Vista -->" ascii
        $s5 = "name=\"Microsoft.Windows.Common-Controls\"" ascii
        $s6 = "<!-- Identify the application dependencies. -->" ascii
        $s7 = "level=\"requireAdministrator\"" ascii
        $s8 = "<requestedExecutionLevel" ascii
        $s9 = "version=\"6.0.0.0\"" ascii
        $s10 = "</compatibility>" ascii
        $s11 = "uiAccess=\"false\"" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1712208 and 12 of them
}
