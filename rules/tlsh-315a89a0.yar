rule Sightlines_tlsh_315a89a0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-315a89a0"
        date = "2026-12-20"
        campaign = "tlsh-315a89a0"
        family = ""
        hash = "1237526d40d52885398a75dc6e9032252111215fb07b3218d3080dc677a4f786"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-315a89a0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned %d, _URC_FATAL_PHASE2_ERROR" ascii
        $s1 = "@integer overflow{invalid syntax}RSA_PKCS1_SHA384.debug_types.dwo\\" ascii
        $s2 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_INSTALL_CONTEXT" ascii
        $s3 = "Linker: LLD 22.1.6 (https://github.com/rust-lang/llvm-project.git dcc3606807c989700e0ac1cac18c31741b" ascii
        $s4 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2() reached bottom => _URC_END_OF_STACK" ascii
        $s5 = "libunwind: unwind_phase2(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s6 = "ithmX25519CertificateTypeNamedGroupECCurveTypeHpkeKemDHKEM_P256_HKDF_SHA256DHKEM_P384_HKDF_SHA384DHK" ascii
        $s7 = "libunwind: unwind_phase1(ex_obj=%p): __unw_step() reached bottom => _URC_END_OF_STACK" ascii
        $s8 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2 failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s9 = "libunwind: unwind_phase1(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s10 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_CONTINUE_UNWIND" ascii
        $s11 = "libunwind: unwind_phase2_forced(ex_obj=%p): calling stop function with _UA_END_OF_STACK" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 2775904 and 12 of them
}
