rule Sightlines_tlsh_e74dd50f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e74dd50f"
        date = "2026-12-05"
        campaign = "tlsh-e74dd50f"
        family = ""
        hash = "115592db6e546ddfaa393b6889a2a0b30910e51f17ad16556446a368844a2654"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e74dd50f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (x86_64-posix-seh-rev1, Built by MinGW-Builds project) 16.2.0" ascii
        $s1 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s2 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s3 = "Partial loss of significance (PLOSS)" ascii
        $s4 = "Total loss of significance (TLOSS)" ascii
        $s5 = "api-ms-win-crt-private-l1-1-0.dll" ascii
        $s6 = "Overflow range error (OVERFLOW)" ascii
        $s7 = "Argument domain error (DOMAIN)" ascii
        $s8 = "Argument singularity (SIGN)" ascii
        $s9 = "runtime error %d" ascii
        $s10 = "8MZuCHcP<H" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 9 of them
}
