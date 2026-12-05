rule Sightlines_tlsh_083b0913_amos
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-083b0913"
        date = "2026-12-03"
        campaign = "tlsh-083b0913"
        family = "amos"
        hash = "2c8d344d44ea99bcf32b4b1a4335be2bc549fdea5040571c26a9ae90168b9b6d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-083b0913.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "__ZNSt3__14__fs10filesystem4pathC2B8ne200100IPcvEERKT_NS2_6formatE" ascii
        $s1 = "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendB8ne200100IPKcLi0EEERS5_T_SA_" ascii
        $s2 = "__ZNSt3__114basic_ofstreamIcNS_11char_traitsIcEEEC1B8ne200100INS_4__fs10filesystem4pathEvEERKT_j" ascii
        $s3 = "__ZNSt3__114basic_ifstreamIcNS_11char_traitsIcEEEC1B8ne200100INS_4__fs10filesystem4pathEvEERKT_j" ascii
        $s4 = "@__ZNSt3__111this_thread9sleep_forERKNS_6chrono8durationIxNS_5ratioILl1ELl1000000000EEEEE" ascii
        $s5 = "@__ZNSt3__14__fs10filesystem28recursive_directory_iteratorC1ERKNS1_4pathENS1_17directory_optionsEPNS" ascii
        $s6 = "__ZNSt3__14__fs10filesystem4pathC2B8ne200100INS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcE" ascii
        $s7 = "@__ZNSt3__14__fs10filesystem18__weakly_canonicalERKNS1_4pathEPNS_10error_codeE" ascii
        $s8 = "__ZNSt3__14pairIKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES6_EC2B8ne200100IPcSA_Li0" ascii
        $s9 = "__ZNSt3__14__fs10filesystem28recursive_directory_iteratorC1ERKNS1_4pathENS1_17directory_optionsEPNS_" ascii
        $s10 = "@__ZNKSt3__14__fs10filesystem4path9__compareENS_17basic_string_viewIcNS_11char_traitsIcEEEE" ascii
        $s11 = "__ZNSt3__1plB8ne200100IcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EERKS9_PKS6" ascii
    condition:
        filesize < 1580256 and 12 of them
}
