rule Sightlines_tlsh_4157167f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-4157167f"
        date = "2026-12-09"
        campaign = "tlsh-4157167f"
        family = ""
        hash = "0ae3b2ffe188542e5ae11976deb2f118fe1f2e7ed79de201a86a52e0f5ae56a9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-4157167f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "__do_global_dtors_aux_fini_array_entry" ascii
        $s1 = "GCC: (Debian/Linaro 4.8.4-1) 4.8.4" ascii
        $s2 = "/usr/lib/aarch64-linux-gnu/crt1.o" ascii
        $s3 = "/usr/lib/aarch64-linux-gnu/crti.o" ascii
        $s4 = "/usr/lib/aarch64-linux-gnu/crtn.o" ascii
        $s5 = "__libc_start_main@@GLIBC_2.17" ascii
        $s6 = "gethostbyname@@GLIBC_2.17" ascii
        $s7 = "/lib/ld-linux-aarch64.so.1" ascii
        $s8 = "_ITM_deregisterTMCloneTable" ascii
        $s9 = "__frame_dummy_init_array_entry" ascii
        $s10 = "_ITM_registerTMCloneTable" ascii
        $s11 = "setsockopt@@GLIBC_2.17" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
