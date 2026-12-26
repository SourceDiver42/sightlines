rule Sightlines_tlsh_9df94e34_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9df94e34"
        date = "2026-12-25"
        campaign = "tlsh-9df94e34"
        family = ""
        hash = "0773c857ee9c7f7dafec91a740f1fb7bf4c230e0ce13d37fd3b5e6a1b5717046"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9df94e34.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "lk'g0e+;48;" ascii
        $s1 = "pCSa=^?7Cd/" ascii
        $s2 = "O&9@ Q0P4," ascii
        $s3 = "4M@<840,7H" ascii
        $s4 = "CV@Go(G?*k" ascii
        $s5 = "E}**wS8Pnc" ascii
        $s6 = "w(MM#F+bk'" ascii
        $s7 = "W;~rrrr?DM<" ascii
        $s8 = "C'.FJJg_O" ascii
        $s9 = "?GC(0Fz!" ascii
        $s10 = "@lnYo3WS" ascii
        $s11 = "cW5?1@bu" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
