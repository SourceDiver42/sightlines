rule Sightlines_tlsh_33daf08b_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-33daf08b"
        date = "2026-12-05"
        campaign = "tlsh-33daf08b"
        family = "mirai"
        hash = "0e3463fcff3c9185964f7ebee514a0729b1019b43c70bb8653cf35cc540811f6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-33daf08b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/home/firmware/build/temp-sh4/gcc-core/gcc/config/sh/lib1funcs.asm" ascii
        $s1 = "__linuxthreads_initial_report_events" ascii
        $s2 = "__GI_pthread_attr_getschedpolicy" ascii
        $s3 = "__GI_pthread_attr_setschedpolicy" ascii
        $s4 = "__pthread_wait_for_restart_signal" ascii
        $s5 = "__stdio_mutex_initializer.3812" ascii
        $s6 = "__GI_pthread_attr_getinheritsched" ascii
        $s7 = "__GI___rpc_thread_svc_max_pollfd" ascii
        $s8 = "__GI_pthread_attr_setinheritsched" ascii
        $s9 = "__pthread_kill_other_threads_np" ascii
        $s10 = "__GI_pthread_attr_getschedparam" ascii
        $s11 = "__pthread_set_own_extricate_if" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
