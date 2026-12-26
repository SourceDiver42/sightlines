rule Sightlines_imphash_00f9d0e1_r77
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-00f9d0e1"
        date = "2026-12-21"
        campaign = "imphash-00f9d0e1"
        family = "r77"
        hash = "0439af9ccfedeb622bbd6bf2beb1ec4295288f4b79086889a5d06732d505b3da"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-00f9d0e1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\\\\.\\pipe\\Masonchildproc32" wide
        $s1 = "\\\\.\\pipe\\Masonchildproc64" wide
        $s2 = "NtQueryDirectoryFileEx" ascii
        $s3 = "SOFTWARE\\Masonconfig" wide
        $s4 = "EnumServicesStatusExW" ascii
        $s5 = "NtDeviceIoControlFile" ascii
        $s6 = "SymGetModuleInfo64" ascii
        $s7 = "NtEnumerateValueKey" ascii
        $s8 = "EnumServiceGroupW" ascii
        $s9 = "ReflectiveDllMain" ascii
        $s10 = "VirtualProtectEx" ascii
        $s11 = "SymLoadModule64" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 9 of them
}
