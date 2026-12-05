rule Sightlines_imphash_b07d7b66_solarisloader
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-b07d7b66"
        date = "2026-12-02"
        campaign = "imphash-b07d7b66"
        family = "solarisloader"
        hash = "0dccb865fd6ea565761ae3407f7e67dedc44acb59ec2568c1d26e002c8dd1e5c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-b07d7b66.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GetSecurityDescriptorOwner" ascii
        $s1 = "GetSecurityDescriptorGroup" ascii
        $s2 = "K32EnumProcessModules" ascii
        $s3 = "K32GetPerformanceInfo" ascii
        $s4 = "MapFileAndCheckSumW" ascii
        $s5 = "CoFreeUnusedLibraries" ascii
        $s6 = "CheckSumMappedFile" ascii
        $s7 = "GetProcessDEPPolicy" ascii
        $s8 = "midiOutGetNumDevs" ascii
        $s9 = "waveOutGetNumDevs" ascii
        $s10 = "RegGetKeySecurity" ascii
        $s11 = "GetRasterizerCaps" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
