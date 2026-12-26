rule Sightlines_tlsh_0aa9580e_adaptixc2
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0aa9580e"
        date = "2026-12-20"
        campaign = "tlsh-0aa9580e"
        family = "adaptixc2"
        hash = "33e0007edec1b51b8f43922d2951e1d6c8dfa7a52a4819436ff89426099f8593"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0aa9580e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s1 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s2 = "N10__cxxabiv120__si_class_type_infoE" ascii
        $s3 = "Partial loss of significance (PLOSS)" ascii
        $s4 = "Total loss of significance (TLOSS)" ascii
        $s5 = "N10__cxxabiv117__class_type_infoE" ascii
        $s6 = "Overflow range error (OVERFLOW)" ascii
        $s7 = "Argument domain error (DOMAIN)" ascii
        $s8 = "Argument singularity (SIGN)" ascii
        $s9 = "Undefined symbol" ascii
        $s10 = "13ConnectorHTTP" ascii
        $s11 = "St9type_info" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
