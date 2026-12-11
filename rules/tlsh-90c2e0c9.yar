rule Sightlines_tlsh_90c2e0c9_billgates
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-90c2e0c9"
        date = "2026-12-10"
        campaign = "tlsh-90c2e0c9"
        family = "billgates"
        hash = "3aad35445acd3163a751c0708169bf2797516c7039134c4bebcfc9f1aa90b0e3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-90c2e0c9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "_ZNSt13__copy_normalILb1ELb1EE6copy_nIN9__gnu_cxx17__normal_iteratorIPP23CThreadNormalAtkExcutorSt6v" ascii
        $s1 = "_ZZN8CManager12DownloadFileEPKcS1_R12CUpdateGatesE6C.1271" ascii
        $s2 = "_ZZN23CThreadKernelAtkExcutor9KWriteCmdEPKcS1_zE5C.119" ascii
        $s3 = "_ZZN8CSysTool18GetBeikongPathfileEvE6C.1237" ascii
        $s4 = "_ZNSt22__copy_backward_normalILb1ELb1EE8copy_b_nIN9__gnu_cxx17__normal_iteratorIPP14CThreadHttpGetSt" ascii
        $s5 = "_ZNK9__gnu_cxx17__normal_iteratorIPKP23CThreadNormalAtkExcutorSt6vectorIS2_SaIS2_EEE4baseEv" ascii
        $s6 = "_ZSt13copy_backwardIN9__gnu_cxx17__normal_iteratorIP15CCompressPacketSt6vectorIS2_SaIS2_EEEES7_ET0_T" ascii
        $s7 = "_ZNKSt6vectorIP23CThreadNormalAtkExcutorSaIS1_EE4sizeEv" ascii
        $s8 = "_ZNSt13__copy_normalILb1ELb0EE6copy_nIN9__gnu_cxx17__normal_iteratorIPK11CFakeCustomSt6vectorIS4_SaI" ascii
        $s9 = "_ZNSt6__copyILb0ESt26random_access_iterator_tagE4copyIPK11CFakeCustomPS3_EET0_T_S8_S7_" ascii
        $s10 = "_ZNSt13__copy_normalILb1ELb1EE6copy_nIN9__gnu_cxx17__normal_iteratorIPP10CThreadTnsSt6vectorIS5_SaIS" ascii
        $s11 = "_ZNK9__gnu_cxx17__normal_iteratorIPP10CThreadTnsSt6vectorIS2_SaIS2_EEEplERKi" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 2446246 and 6 of them
}
