rule Sightlines_imphash_2f1f4bcc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-2f1f4bcc"
        date = "2026-12-05"
        campaign = "imphash-2f1f4bcc"
        family = ""
        hash = "2f33091156575f48f8d7ab7ddc465c551d0ee18259c7759a771100048508a669"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-2f1f4bcc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s1 = "Partial loss of significance (PLOSS)" ascii
        $s2 = "Total loss of significance (TLOSS)" ascii
        $s3 = "Overflow range error (OVERFLOW)" ascii
        $s4 = "Argument domain error (DOMAIN)" ascii
        $s5 = "Argument singularity (SIGN)" ascii
        $s6 = "GCC: (GNU) 9.3-win32 20200320" ascii
        $s7 = "GCC: (GNU) 10-win32 20220113" ascii
        $s8 = "__lconv_init" ascii
        $s9 = "__initenv" ascii
        $s10 = "_commode" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2259968 and 11 of them
}
