rule Sightlines_tlsh_87c6002c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-87c6002c"
        date = "2026-12-22"
        campaign = "tlsh-87c6002c"
        family = ""
        hash = "09b320d575b456b1199e4e2b09d34d4200fb8146b297ca78d06d80e9158a45e0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-87c6002c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ucrtbase._invalid_parameter_noinfo_noreturn" ascii
        $s1 = "ucrtbase._get_thread_local_invalid_parameter_handler" ascii
        $s2 = "ucrtbase._get_narrow_winmain_command_line" ascii
        $s3 = "ucrtbase._set_thread_local_invalid_parameter_handler" ascii
        $s4 = "ucrtbase._get_initial_narrow_environment" ascii
        $s5 = "ucrtbase._get_invalid_parameter_handler" ascii
        $s6 = "ucrtbase._get_wide_winmain_command_line" ascii
        $s7 = "ucrtbase._register_thread_local_exe_atexit_callback" ascii
        $s8 = "ucrtbase._set_invalid_parameter_handler" ascii
        $s9 = "ucrtbase._initialize_narrow_environment" ascii
        $s10 = "ucrtbase._get_initial_wide_environment" ascii
        $s11 = "ucrtbase._initialize_wide_environment" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
