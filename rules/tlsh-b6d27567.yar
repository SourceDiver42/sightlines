rule Sightlines_tlsh_b6d27567_amos
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b6d27567"
        date = "2026-12-21"
        campaign = "tlsh-b6d27567"
        family = "amos"
        hash = "15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b6d27567.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "@__ZNSt3__14__fs10filesystem16__symlink_statusERKNS1_4pathEPNS_10error_codeE" ascii
        $s1 = "@__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm" ascii
        $s2 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE6xsputnEPKcl" ascii
        $s3 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE9showmanycEv" ascii
        $s4 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE5imbueERKNS_6localeE" ascii
        $s5 = "@__ZNSt3__14__fs10filesystem18directory_iteratorC1ERKNS1_4pathEPNS_10error_codeENS1_17directory_opti" ascii
        $s6 = "@__ZNSt3__14__fs10filesystem8__statusERKNS1_4pathEPNS_10error_codeE" ascii
        $s7 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE6xsgetnEPcl" ascii
        $s8 = "ZNSt3__14__fs10filesystem20__is_pathable_stringINS_12basic_stringIcNS_11char_traitsIcEENS_9allocator" ascii
        $s9 = "@__ZNSt3__14__fs10filesystem20__is_pathable_stringINS_12basic_stringIcNS_11char_traitsIcEENS_9alloca" ascii
        $s10 = "@__ZNSt3__14__fs10filesystem11__copy_fileERKNS1_4pathES4_NS1_12copy_optionsEPNS_10error_codeE" ascii
        $s11 = "__ZNSt3__14__fs10filesystem18directory_iteratorC1ERKNS1_4pathEPNS_10error_codeENS1_17directory_optio" ascii
    condition:
        filesize < 1048576 and 12 of them
}
