rule Sightlines_tlsh_89590123_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-89590123"
        date = "2026-12-11"
        campaign = "tlsh-89590123"
        family = ""
        hash = "613391637efccf1d982dc051fd8de8ff910d7daa91dc23bb8beb2a9d59683bf7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-89590123.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s1 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s2 = "Partial loss of significance (PLOSS)" ascii
        $s3 = "Total loss of significance (TLOSS)" ascii
        $s4 = "Overflow range error (OVERFLOW)" ascii
        $s5 = "Argument domain error (DOMAIN)" ascii
        $s6 = "Argument singularity (SIGN)" ascii
        $s7 = "GCC: (GNU) 13-win32" ascii
        $s8 = ":MZu[HcB<H" ascii
        $s9 = "__initenv" ascii
        $s10 = "_commode" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 11 of them
}
