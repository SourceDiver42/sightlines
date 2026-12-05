rule Sightlines_tlsh_ac88ddcc_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-ac88ddcc"
        date = "2026-12-02"
        campaign = "tlsh-ac88ddcc"
        family = "coinminer"
        hash = "4c60bfd30850058f06a8b4e51b939bccc3824284da1c0b1d0037c373c18c7bd2"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-ac88ddcc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned %d, _URC_FATAL_PHASE2_ERROR" ascii
        $s1 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_INSTALL_CONTEXT" ascii
        $s2 = "Linker: LLD 22.1.6 (https://github.com/rust-lang/llvm-project.git dcc3606807c989700e0ac1cac18c31741b" ascii
        $s3 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2() reached bottom => _URC_END_OF_STACK" ascii
        $s4 = "libunwind: unwind_phase2(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s5 = "ithmX25519CertificateTypeNamedGroupECCurveTypeHpkeKemDHKEM_P256_HKDF_SHA256DHKEM_P384_HKDF_SHA384DHK" ascii
        $s6 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2 failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s7 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_CONTINUE_UNWIND" ascii
        $s8 = "libunwind: unwind_phase2_forced(ex_obj=%p): calling stop function with _UA_END_OF_STACK" ascii
        $s9 = "libunwind: unwind_phase2(ex_obj=%p): _URC_INSTALL_CONTEXT" ascii
        $s10 = "libunwind: unwind_phase2_forced(ex_obj=%p): __unw_get_proc_info failed => _URC_END_OF_STACK" ascii
        $s11 = "u24OtherErrorPskKeyExchangeModetyppayloadSingleProtocolNameCertificateStatusTypeAES_128_GCMAES_256_G" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 3309536 and 12 of them
}
