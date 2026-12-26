rule Sightlines_tlsh_d7dc03b7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-d7dc03b7"
        date = "2026-12-23"
        campaign = "tlsh-d7dc03b7"
        family = ""
        hash = "07f4f0918947823244052913114293a71001a3bda5af671f04d9601a6afcf500"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-d7dc03b7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "bb_msg_can_not_create_raw_socket" ascii
        $s1 = "bb_msg_perm_denied_are_you_root" ascii
        $s2 = "find_real_root_device_name" ascii
        $s3 = "bb_get_last_path_component" ascii
        $s4 = "bb_fflush_stdout_and_exit" ascii
        $s5 = "bb_xprint_and_close_file" ascii
        $s6 = "get_terminal_width_height" ascii
        $s7 = "bb_msg_memory_exhausted" ascii
        $s8 = "bb_process_escape_sequence" ascii
        $s9 = "add_to_ino_dev_hashtable" ascii
        $s10 = "find_unused_loop_device" ascii
        $s11 = "bb_default_login_shell" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
