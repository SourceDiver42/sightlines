rule Sightlines_imphash_0eba5716_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-0eba5716"
        date = "2026-12-10"
        campaign = "imphash-0eba5716"
        family = ""
        hash = "0d66e440aa999eef6ddfaba90539dba0304b5fa86a2f714cb11f8b8f48f46645"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-0eba5716.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "CoMarshalInterThreadInterfaceInStream" ascii
        $s1 = "_o__invalid_parameter_noinfo_noreturn" ascii
        $s2 = "api-ms-win-crt-private-l1-1-0.dll" ascii
        $s3 = "CoGetInterfaceAndReleaseStream" ascii
        $s4 = "_o__initialize_narrow_environment" ascii
        $s5 = "GetSecurityDescriptorControl" ascii
        $s6 = "_o___std_type_info_destroy_list" ascii
        $s7 = "GetSystemWindowsDirectoryW" ascii
        $s8 = "_o___stdio_common_vswprintf_s" ascii
        $s9 = "GetSecurityDescriptorOwner" ascii
        $s10 = "_o__register_onexit_function" ascii
        $s11 = "GetSecurityDescriptorSacl" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
