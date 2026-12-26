rule Sightlines_imphash_64ca4d76_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-64ca4d76"
        date = "2026-12-22"
        campaign = "imphash-64ca4d76"
        family = "coinminer"
        hash = "391843d6f6fe100174b27931021dccdae9bb413620831653d126e91812713d4c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-64ca4d76.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s1 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s2 = "Partial loss of significance (PLOSS)" ascii
        $s3 = "Total loss of significance (TLOSS)" ascii
        $s4 = "Overflow range error (OVERFLOW)" ascii
        $s5 = "Argument domain error (DOMAIN)" ascii
        $s6 = "Argument singularity (SIGN)" ascii
        $s7 = "__initenv" ascii
        $s8 = "_commode" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5709824 and 9 of them
}
