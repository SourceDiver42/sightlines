rule Sightlines_imphash_4ee71b21_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-4ee71b21"
        date = "2026-12-22"
        campaign = "imphash-4ee71b21"
        family = ""
        hash = "33f5c5499474834c23005f3bea43ebb7374fc8ed859f0bd62aeac204f42d294b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-4ee71b21.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<?xml version='1.0' encoding='utf-8' standalone='yes'?>" ascii
        $s1 = "    name=\"Microsoft.Windows.Shell.rundll32\"" ascii
        $s2 = "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s3 = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"  xmlns:asmv3=\"urn:schemas-microsoft-com:asm.v3\" m" ascii
        $s4 = "            <requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>" ascii
        $s5 = "<!-- Copyright (c) Microsoft Corporation -->" ascii
        $s6 = "api-ms-win-core-kernel32-private-l1-1-0.dll" ascii
        $s7 = "api-ms-win-core-processthreads-l1-1-0.dll" ascii
        $s8 = "api-ms-win-core-processenvironment-l1-1-0.dll" ascii
        $s9 = "api-ms-win-core-libraryloader-l1-2-0.dll" ascii
        $s10 = "api-ms-win-core-errorhandling-l1-1-0.dll" ascii
        $s11 = "ext-ms-win-ntuser-windowclass-l1-1-0.dll" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
