rule Sightlines_tlsh_26f29034_valleyrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-26f29034"
        date = "2026-12-24"
        campaign = "tlsh-26f29034"
        family = "valleyrat"
        hash = "301d357e1c0c6e310200445924651f5c92261a6cf977b5159854f43b48e3add1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-26f29034.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s1 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s2 = "Partial loss of significance (PLOSS)" ascii
        $s3 = "Total loss of significance (TLOSS)" ascii
        $s4 = "Overflow range error (OVERFLOW)" ascii
        $s5 = "Argument domain error (DOMAIN)" ascii
        $s6 = "Argument singularity (SIGN)" ascii
        $s7 = "ATUWVSLcY" ascii
        $s8 = "__initenv" ascii
        $s9 = "_commode" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 10 of them
}
