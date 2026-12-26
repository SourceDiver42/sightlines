rule Sightlines_tlsh_6b67f704_valleyrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-6b67f704"
        date = "2026-12-07"
        campaign = "tlsh-6b67f704"
        family = "valleyrat"
        hash = "618ddd03544caece5f65fe02b2223f9ce390d2ecd4d45d5292e90782a78656cf"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-6b67f704.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "N12_GLOBAL__N_116itanium_demangle19SizeofParamPackExprE" ascii
        $s1 = "N12_GLOBAL__N_116itanium_demangle29PointerToMemberConversionExprE" ascii
        $s2 = "N12_GLOBAL__N_116itanium_demangle20PostfixQualifiedTypeE" ascii
        $s3 = "N12_GLOBAL__N_116itanium_demangle13SubobjectExprE" ascii
        $s4 = "N12_GLOBAL__N_116itanium_demangle18ArraySubscriptExprE" ascii
        $s5 = "N12_GLOBAL__N_116itanium_demangle15PixelVectorTypeE" ascii
        $s6 = "N12_GLOBAL__N_116itanium_demangle17VendorExtQualTypeE" ascii
        $s7 = "N12_GLOBAL__N_116itanium_demangle32ConstrainedTypeTemplateParamDeclE" ascii
        $s8 = "N12_GLOBAL__N_116itanium_demangle9ThrowExprE" ascii
        $s9 = "N12_GLOBAL__N_116itanium_demangle24ForwardTemplateReferenceE" ascii
        $s10 = "N12_GLOBAL__N_116itanium_demangle19PointerToMemberTypeE" ascii
        $s11 = "N12_GLOBAL__N_116itanium_demangle22ElaboratedTypeSpefTypeE" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
