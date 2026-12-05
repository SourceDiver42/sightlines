rule Sightlines_tlsh_9cf688dc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9cf688dc"
        date = "2026-12-04"
        campaign = "tlsh-9cf688dc"
        family = ""
        hash = "349e3cf93697307e429e42dffc61c3066e30e40c437b77998efe2270eb7a5dd6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9cf688dc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "POST /GponForm/diag_" ascii
        $s1 = "or{kOk`Xhnt%dS$v'" ascii
        $s2 = "_[ABCDEFGHIJKLMN" ascii
        $s3 = "ACCEI'ud',d#67PR" ascii
        $s4 = " %d which means" ascii
        $s5 = "569d75v30)un'l" ascii
        $s6 = "812f843a42db38f4" ascii
        $s7 = "-SEARCH *7,\"n" ascii
        $s8 = "(86>5%)zfhc<c" ascii
        $s9 = "OST /cdn-cgi/" ascii
        $s10 = "gzip, deflat" ascii
        $s11 = "mes/ HTTP/1.1" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
