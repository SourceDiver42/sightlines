rule Sightlines_host_22a6e299_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-22a6e299"
        date = "2026-11-10"
        campaign = "host-22a6e299"
        family = ""
        hash = "3e6d91e93ad2c6ae30069a3a02c919f302a4c216b88ea2c6116340531869b4cd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-22a6e299.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "__do_global_dtors_aux_fini_array_entry" ascii
        $s1 = "_ITM_deregisterTMCloneTable" ascii
        $s2 = "__frame_dummy_init_array_entry" ascii
        $s3 = "_ITM_registerTMCloneTable" ascii
        $s4 = "realpath@@GLIBC_2.3" ascii
        $s5 = "deregister_tm_clones" ascii
        $s6 = "_GLOBAL_OFFSET_TABLE_" ascii
        $s7 = "__libc_start_main" ascii
        $s8 = "__init_array_start" ascii
        $s9 = "/tmp/log_de.log" ascii
        $s10 = "__init_array_end" ascii
        $s11 = ".gnu.version_r" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
