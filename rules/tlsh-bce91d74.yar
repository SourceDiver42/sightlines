rule Sightlines_tlsh_bce91d74_bqtlock
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-bce91d74"
        date = "2026-12-21"
        campaign = "tlsh-bce91d74"
        family = "bqtlock"
        hash = "1259b867a6b2b04e07d85fd96d19919be68823d608b151eae9ad9ea499a6d053"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-bce91d74.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".xdata$_ZNSt12_GLOBAL__N_1L14read_utf16_bomILb0EEEvRNS_5rangeIKDsXT_EEERSt12codecvt_mode" ascii
        $s1 = ".pdata$_ZNSt12_GLOBAL__N_1L14read_utf16_bomILb0EEEvRNS_5rangeIKDsXT_EEERSt12codecvt_mode" ascii
        $s2 = ".pdata$_ZNSt12_GLOBAL__N_1L8utf16_inIcDsEENSt12codecvt_base6resultERNS_5rangeIKT_Lb1EEERNS3_IT0_Lb1E" ascii
        $s3 = ".xdata$_ZNSt12_GLOBAL__N_1L8utf16_inIcDsEENSt12codecvt_base6resultERNS_5rangeIKT_Lb1EEERNS3_IT0_Lb1E" ascii
        $s4 = ".text$_ZNSt12_GLOBAL__N_1L14read_utf16_bomILb0EEEvRNS_5rangeIKDsXT_EEERSt12codecvt_mode" ascii
        $s5 = ".xdata$_ZNSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EED0Ev" ascii
        $s6 = ".xdata$_ZNSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EED2Ev" ascii
        $s7 = ".pdata$_ZNSt12_GLOBAL__N_1L9utf16_outIDscEENSt12codecvt_base6resultERNS_5rangeIKT_Lb1EEERNS3_IT0_Lb1" ascii
        $s8 = ".xdata$_ZNSt12_GLOBAL__N_1L9utf16_outIDscEENSt12codecvt_base6resultERNS_5rangeIKT_Lb1EEERNS3_IT0_Lb1" ascii
        $s9 = ".rdata$_ZTVNSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EEE" ascii
        $s10 = ".text$_ZNSt12_GLOBAL__N_1L8utf16_inIcDsEENSt12codecvt_base6resultERNS_5rangeIKT_Lb1EEERNS3_IT0_Lb1EE" ascii
        $s11 = ".xdata$_ZNSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb1EED0Ev" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8067146 and 12 of them
}
