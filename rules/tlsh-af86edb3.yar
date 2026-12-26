rule Sightlines_tlsh_af86edb3_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-af86edb3"
        date = "2026-12-24"
        campaign = "tlsh-af86edb3"
        family = ""
        hash = "84812f669b64c212a8e1547ea7385bb7560ecfa30cb46c154639d566a4e5a2e9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-af86edb3.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "@__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm" ascii
        $s1 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE6xsputnEPKcl" ascii
        $s2 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE9showmanycEv" ascii
        $s3 = "@__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEmmPKcm" ascii
        $s4 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE6xsgetnEPcl" ascii
        $s5 = "@__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_mmRKS4_" ascii
        $s6 = "@__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7replaceEmmPKc" ascii
        $s7 = "@__ZNSt3__115basic_streambufIcNS_11char_traitsIcEEE5uflowEv" ascii
        $s8 = "@__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKcm" ascii
        $s9 = "@__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findEcm" ascii
        $s10 = "@__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5rfindEcm" ascii
        $s11 = "@__ZTv0_n24_NSt3__113basic_ostreamIcNS_11char_traitsIcEEED0Ev" ascii
    condition:
        filesize < 1697632 and 12 of them
}
