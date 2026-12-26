rule Sightlines_tlsh_46ba8f56_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-46ba8f56"
        date = "2026-12-22"
        campaign = "tlsh-46ba8f56"
        family = ""
        hash = "092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-46ba8f56.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/lib64/ld-linux-x86-64.so.2" ascii
        $s1 = "_ITM_deregisterTMCloneTable" ascii
        $s2 = "_ITM_registerTMCloneTable" ascii
        $s3 = "pthread_setaffinity_np" ascii
        $s4 = "pthread_setschedprio" ascii
        $s5 = "backtrace_symbols" ascii
        $s6 = "sched_getaffinity" ascii
        $s7 = "__ctype_tolower_loc" ascii
        $s8 = "__ctype_toupper_loc" ascii
        $s9 = "libpthread.so.0" ascii
        $s10 = "__libc_start_main" ascii
        $s11 = "getprotobynumber" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
