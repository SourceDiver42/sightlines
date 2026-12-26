rule Sightlines_tlsh_9c71687d_njrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9c71687d"
        date = "2026-12-10"
        campaign = "tlsh-9c71687d"
        family = "njrat"
        hash = "1167be18640e28a0c1ee3d200549125a6ab40b79fcc998e7be6ccfe9ffc0a242"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9c71687d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide
        $s4 = "netsh firewall delete allowedprogram \"" wide
        $s5 = "netsh firewall add allowedprogram \"" wide
        $s6 = "processInformationLength" ascii
        $s7 = "capGetDriverDescriptionA" ascii
        $s8 = "NtSetInformationProcess" ascii
        $s9 = "processInformationClass" ascii
        $s10 = "CompareObjectEqual" ascii
        $s11 = "SEE_MASK_NOZONECHECKS" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
