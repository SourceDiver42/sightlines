rule Sightlines_imphash_cd6d426c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-cd6d426c"
        date = "2026-12-04"
        campaign = "imphash-cd6d426c"
        family = ""
        hash = "2db23dbabf20814d496c61778c178ecf7a0da76f199f5476f45b4bbd650a4dd4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-cd6d426c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s1 = "Partial loss of significance (PLOSS)" ascii
        $s2 = "Total loss of significance (TLOSS)" ascii
        $s3 = "Overflow range error (OVERFLOW)" ascii
        $s4 = "Argument domain error (DOMAIN)" ascii
        $s5 = "GCC: (GNU) 9.2-win32 20191008" ascii
        $s6 = "Argument singularity (SIGN)" ascii
        $s7 = "GCC: (GNU) 9.3-win32 20200320" ascii
        $s8 = "%c%c%c%c%c%c%c%c%cMSSE-%d-server" ascii
        $s9 = "__lconv_init" ascii
        $s10 = "__initenv" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 9282064 and 11 of them
}
