rule Sightlines_tlsh_e5d66d9f_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e5d66d9f"
        date = "2026-12-23"
        campaign = "tlsh-e5d66d9f"
        family = "mirai"
        hash = "140db3a6265e247b3cd3add2dd6614a1c169bbbb83bf1ac05b085a0cd6884df6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e5d66d9f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Linker: LLD 23.1.5 (https://github.com/rust-lang/llvm-project.git 0a5579eb649d3634a9c30ac873300cc294" ascii
        $s1 = "NYd|{invalid syntax}RSA_PKCS1_SHA384.debug_types.dwo\\" ascii
        $s2 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned %d, _URC_FATAL_PHASE2_ERROR" ascii
        $s3 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_INSTALL_CONTEXT" ascii
        $s4 = "timeout = float(os.environ.get('ENDPOINT_DISCOVERY_TIMEOUT', '5'))" ascii
        $s5 = "sleep 2; exec \"$0\" --quietfrost-relay.invalid258EAFA5-E914-47DA-95CA-C5AB0DC85B11ws upgrade refuseds" ascii
        $s6 = "#-\"version\"/index.htmlstorybookCHANNEL_OPTIONS/iframe.htmlUnknown glob optionjupyter/api/statusstart" ascii
        $s7 = "KHTML, like Gecko) Chrome/129.0 Mobile Safari/537.36raw IPv6 socket denied (PermissionDenied): run a" ascii
        $s8 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2() reached bottom => _URC_END_OF_STACK" ascii
        $s9 = "libunwind: unwind_phase2(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s10 = "libunwind: unwind_phase1(ex_obj=%p): __unw_step() reached bottom => _URC_END_OF_STACK" ascii
        $s11 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2 failed => _URC_FATAL_PHASE1_ERROR" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 6610720 and 12 of them
}
