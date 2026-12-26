rule Sightlines_tlsh_56a64d8a_ladvix
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-56a64d8a"
        date = "2026-12-22"
        campaign = "tlsh-56a64d8a"
        family = "ladvix"
        hash = "0062a03920d4a033a59c27f1d780dfd809781e57d3ff7b9585b062f3e4a53f76"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-56a64d8a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<>@o$:,.l+*^?=)(|AB&%;D{!wkUxzvutsrqp_nm-ihgfFCcba~K23456789eyd1XSNQWTZMIRHGVOYLjPJE/][" ascii
        $s1 = "/lib64/ld-linux-x86-64.so.2" ascii
        $s2 = "_ITM_deregisterTMCloneTable" ascii
        $s3 = "_ITM_registerTMCloneTable" ascii
        $s4 = "Ym9uZ3JpcHo0amV6dXoK" ascii
        $s5 = "__libc_start_main" ascii
        $s6 = "__errno_location" ascii
        $s7 = "__stack_chk_fail" ascii
        $s8 = "__cxa_finalize" ascii
        $s9 = "__gmon_start__" ascii
        $s10 = "__strcpy_chk" ascii
        $s11 = "GLIBC_2.3.4" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
