rule Sightlines_tlsh_18c19790_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-18c19790"
        date = "2026-12-08"
        campaign = "tlsh-18c19790"
        family = ""
        hash = "19688b23a39f5ee3c16fdea73097cae0aae07acd0d9e455287ebd9f175170ed2"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-18c19790.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "64usizef32f64!..._R__R_ZNZN_$SPBPRFLTGTLPRP@{size limit reached}`fmt::Error` from `SizeLimitedFmtAda" ascii
        $s1 = "egin_short_backtracesdwpnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrac" ascii
        $s2 = "mpossible without a `fmt::Formatter`> , unsafe C\" fn()- + {: punycode{}.llvm.{recursion limit reache" ascii
        $s3 = "d: (source_pos + 2) & out_buf_size_mask < out_slice.len()TryFromSliceError?`fmt::Error`s should be i" ascii
        $s4 = "ailed: key as usize != KEY_SENTVAL, aborting" ascii
        $s5 = "pack-v3-magicpack-v3-encryptStreamCipherErrorassertion failed: copy_len <= data.len():/:\\capacity ov" ascii
        $s6 = "/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/miniz_oxide-0.9.1/src/inflate/output_buff" ascii
        $s7 = "DW_CFA_def_cfa_expression(expression=0x%lx, length=%lu)" ascii
        $s8 = "libunwind: malformed DW_CFA_GNU_negative_offset_extended DWARF unwind, reg too big" ascii
        $s9 = "libunwind: malformed DW_CFA_val_offset DWARF unwind, reg (%lu) out of range" ascii
        $s10 = "libunwind: malformed DW_CFA_val_expression DWARF unwind, reg too big" ascii
        $s11 = "ion failed: signal(libc::SIGPIPE, handler) != libc::SIG_ERR, aborting" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1161106 and 12 of them
}
