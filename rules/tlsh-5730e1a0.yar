rule Sightlines_tlsh_5730e1a0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-5730e1a0"
        date = "2026-12-20"
        campaign = "tlsh-5730e1a0"
        family = ""
        hash = "070c1897178bd72a8d1be97936d871cfc31168560b18df73451c226fe2afe2e3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-5730e1a0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s1 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s2 = "Partial loss of significance (PLOSS)" ascii
        $s3 = "Total loss of significance (TLOSS)" ascii
        $s4 = "Overflow range error (OVERFLOW)" ascii
        $s5 = "Argument domain error (DOMAIN)" ascii
        $s6 = "Argument singularity (SIGN)" ascii
        $s7 = "GCC: (GNU) 15-win32" ascii
        $s8 = "GCC: (GNU) 13-win32" ascii
        $s9 = "8MZuGHcP<H" ascii
        $s10 = "__initenv" ascii
        $s11 = "_commode" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
