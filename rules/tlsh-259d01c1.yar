rule Sightlines_tlsh_259d01c1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-259d01c1"
        date = "2026-12-23"
        campaign = "tlsh-259d01c1"
        family = ""
        hash = "0e09d71299b4996baaec4d3c5fac9dea9bb0d7e5800ad2ed327ecb0d3a777c19"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-259d01c1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SOFTWARE\\Microsoft\\VisualStudio\\10.0\\Setup\\VS" wide
        $s1 = "Stack area around _alloca memory reserved by this function is corrupted" ascii
        $s2 = "Changing the code in this way will not affect the quality of the resulting optimized code." ascii
        $s3 = "The value of ESP was not properly saved across a function call.  This is usually a result of calling" ascii
        $s4 = "Stack memory around _alloca was corrupted" ascii
        $s5 = "he source of the cast with the appropriate bitmask.  For example:  " ascii
        $s6 = "Allocation number within this function: " ascii
        $s7 = "A variable is being used without being initialized." ascii
        $s8 = "A cast to a smaller data type has caused a loss of data.  If this was intentional, you should mask t" ascii
        $s9 = "A local variable was used before it was initialized" ascii
        $s10 = "Local variable used before initialization" ascii
        $s11 = "Cast to smaller type causing loss of data" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
