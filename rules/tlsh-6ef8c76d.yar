rule Sightlines_tlsh_6ef8c76d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-6ef8c76d"
        date = "2026-12-04"
        campaign = "tlsh-6ef8c76d"
        family = ""
        hash = "079e0935f903f9e2076225d7bad46518c5b47ac5c0def9643273575d0062f2bd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-6ef8c76d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "B!D#E%F'G)H+I-J/K1L3M5N7O9P;Q=R?SATCUEVGWIXKYMZO[Q\\S]U^W_Y`[a]b_c`daebfdgehfijjlknlpmrnspvqx" wide
        $s1 = "2System.Linq.Enumerable+<SkipWhileIterator>d__283`1" ascii
        $s2 = ",System.Linq.Enumerable+<ZipIterator>d__361`2" ascii
        $s3 = "0System.Linq.Enumerable+<ExceptByIterator>d__89`2" ascii
        $s4 = "2System.Linq.Enumerable+<TakeWhileIterator>d__318`1" ascii
        $s5 = "2System.Linq.Enumerable+<TakeWhileIterator>d__320`1" ascii
        $s6 = "2System.Linq.Enumerable+<ArrayChunkIterator>d__39`1" ascii
        $s7 = "2System.Linq.Enumerable+<SkipWhileIterator>d__281`1" ascii
        $s8 = "9System.Linq.Enumerable+<TakeRangeFromEndIterator>d__316`1" ascii
        $s9 = "2System.Linq.Enumerable+<GroupJoinIterator>d__113`4" ascii
        $s10 = "2System.Linq.Enumerable+<RightJoinIterator>d__248`4" ascii
        $s11 = ",System.Linq.Enumerable+<ZipIterator>d__362`3" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1396384 and 12 of them
}
