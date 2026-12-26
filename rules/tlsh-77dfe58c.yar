rule Sightlines_tlsh_77dfe58c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-77dfe58c"
        date = "2026-12-24"
        campaign = "tlsh-77dfe58c"
        family = ""
        hash = "42094a32a589e773c3c70de4e60b8820ba0f22f4b4263aada9b82a8827e02b34"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-77dfe58c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "_64-linuH3S" ascii
        $s1 = "/x86_64-H3S" ascii
        $s2 = "x86_64-lH3C" ascii
        $s3 = "inux-gnuH3S" ascii
        $s4 = "inux-gnuH9C" ascii
        $s5 = "/lib/x86H3" ascii
        $s6 = "/usr/libH3" ascii
        $s7 = "/usr/libH9" ascii
        $s8 = "G(H9G s2L" ascii
        $s9 = "O(H;y udH" ascii
        $s10 = "S(H9S s8L" ascii
        $s11 = "AWAVAUATS1" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
