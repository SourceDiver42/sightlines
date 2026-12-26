rule Sightlines_tlsh_9cf688dc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9cf688dc"
        date = "2026-12-24"
        campaign = "tlsh-9cf688dc"
        family = ""
        hash = "328f4e0e8503411089f488fba441e470aa6bc323f60b49e7b5fefb0424121355"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9cf688dc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "or{kOk`Xhnt%dS$v'" ascii
        $s1 = "_[ABCDEFGHIJKLMN" ascii
        $s2 = "ACCEI'ud',d#67PR" ascii
        $s3 = " %d which means" ascii
        $s4 = "(86>5%)zfhc<c" ascii
        $s5 = "OST /cdn-cgi/" ascii
        $s6 = "User-Agent:*" ascii
        $s7 = ";vgodieq2w3" ascii
        $s8 = "rundev/shmo" ascii
        $s9 = "lk'g0e+;48;" ascii
        $s10 = "pCSa=^?7Cd/" ascii
        $s11 = "O&9@ Q0P4," ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 9 of them
}
