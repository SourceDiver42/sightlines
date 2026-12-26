rule Sightlines_tlsh_b5a2a151_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b5a2a151"
        date = "2026-12-11"
        campaign = "tlsh-b5a2a151"
        family = "mirai"
        hash = "05a249b00088ba605f7fee1014cd9279f480ebc2dccff317e95ebc65b84fce57"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b5a2a151.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "__do_global_dtors_aux_fini_array_entry" ascii
        $s1 = "program_invocation_short_name" ascii
        $s2 = "isa_bit_quirk_no_volatile_ce" ascii
        $s3 = "__frame_dummy_init_array_entry" ascii
        $s4 = "Required key not available" ascii
        $s5 = "isa_bit_quirk_aes_1742098" ascii
        $s6 = "Key was rejected by service" ascii
        $s7 = "__do_orphaned_stdio_locks" ascii
        $s8 = "__clock_nanosleep_time64" ascii
        $s9 = "isa_bit_quirk_no_asmcpu" ascii
        $s10 = "__towrite_needs_stdio_exit" ascii
        $s11 = "pthread_setcancelstate.c" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 9 of them
}
