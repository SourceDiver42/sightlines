rule Sightlines_tlsh_9cf688dc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9cf688dc"
        date = "2026-12-09"
        campaign = "tlsh-9cf688dc"
        family = ""
        hash = "349e3cf93697307e429e42dffc61c3066e30e40c437b77998efe2270eb7a5dd6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9cf688dc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$Id: UPX 3.95 Copyright (C) 1996-2018 the UPX Team. All Rights Reserved. $" ascii
        $s1 = "$Info: This file is packed with the UPX executable packer http://upx.sf.net $" ascii
        $s2 = "(!PROT_EXEC|PROT_WRITE failed." ascii
        $s3 = "POST /GponForm/diag_" ascii
        $s4 = "or{kOk`Xhnt%dS$v'" ascii
        $s5 = "_[ABCDEFGHIJKLMN" ascii
        $s6 = "ACCEI'ud',d#67PR" ascii
        $s7 = "!/proc/self/exe7" ascii
        $s8 = " %d which means" ascii
        $s9 = "569d75v30)un'l" ascii
        $s10 = "812f843a42db38f4" ascii
        $s11 = "-SEARCH *7,\"n" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 8 of them
}
