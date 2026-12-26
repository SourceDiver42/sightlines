rule Sightlines_tlsh_c160c39e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c160c39e"
        date = "2026-12-20"
        campaign = "tlsh-c160c39e"
        family = ""
        hash = "080139fc3cca83709632c85ab56dd3bbdb0cb11bc477a79554dd1bc5ce56d126"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c160c39e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "(c) Software Update Services. All rights reserved." wide
        $s1 = "  <description>Update Client</description>" ascii
        $s2 = "SOFTWARE\\Microsoft\\Cryptography" wide
        $s3 = "invalid random_device value" ascii
        $s4 = "    name=\"Update.Client\"" ascii
        $s5 = "OneDrive sync updater" wide
        $s6 = "Wow64GetThreadContext" ascii
        $s7 = "Wow64SetThreadContext" ascii
        $s8 = "NtWriteVirtualMemory" ascii
        $s9 = "  <assemblyIdentity" ascii
        $s10 = "NtMapViewOfSection" ascii
        $s11 = "NtGetContextThread" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2219008 and 12 of them
}
