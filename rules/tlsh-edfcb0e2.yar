rule Sightlines_tlsh_edfcb0e2_amos
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-edfcb0e2"
        date = "2026-12-10"
        campaign = "tlsh-edfcb0e2"
        family = "amos"
        hash = "01f21af273614080ab4daa78eeb7a723edc5720703a893e2f7c512b3274464c4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-edfcb0e2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "__ZZ27copyDirectoryWithExclusionsRKNSt3__14__fs10filesystem4pathES4_RKNS_6vectorINS_12basic_stringIc" ascii
        $s1 = "__ZNSt3__14__fs10filesystem4pathC2B8ne200100IPcvEERKT_NS2_6formatE" ascii
        $s2 = "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendB8ne200100IPKcLi0EEERS5_T_SA_" ascii
        $s3 = "__ZNSt3__114basic_ofstreamIcNS_11char_traitsIcEEEC1B8ne200100INS_4__fs10filesystem4pathEvEERKT_j" ascii
        $s4 = "@__ZNSt3__14__fs10filesystem28recursive_directory_iteratorC1ERKNS1_4pathENS1_17directory_optionsEPNS" ascii
        $s5 = "__ZNSt3__14__fs10filesystem4pathC2B8ne200100INS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcE" ascii
        $s6 = "@__ZNSt3__14__fs10filesystem18__weakly_canonicalERKNS1_4pathEPNS_10error_codeE" ascii
        $s7 = "__ZNSt3__14pairIKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES6_EC2B8ne200100IPcSA_Li0" ascii
        $s8 = "__ZNSt3__14__fs10filesystem28recursive_directory_iteratorC1ERKNS1_4pathENS1_17directory_optionsEPNS_" ascii
        $s9 = "@__ZNKSt3__14__fs10filesystem4path9__compareENS_17basic_string_viewIcNS_11char_traitsIcEEEE" ascii
        $s10 = "__ZNSt3__128__exception_guard_exceptionsINS_29_AllocatorDestroyRangeReverseINS_9allocatorINS_12basic" ascii
        $s11 = "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2B8ne200100EPKcm" ascii
    condition:
        filesize < 1048576 and 10 of them
}
