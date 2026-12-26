rule Sightlines_tlsh_8a95a820_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-8a95a820"
        date = "2026-12-09"
        campaign = "tlsh-8a95a820"
        family = ""
        hash = "037b0aac4c63f368692492b6a33a3e2498e5acf22015190d3ee2e25cbb69c824"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-8a95a820.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/usr/lib/libSystem.B.dylib" ascii
        $s1 = "_realpath$DARWIN_EXTSN" ascii
        $s2 = "tcp_stager_darwin_arm64" ascii
        $s3 = "__mh_execute_header" ascii
        $s4 = "___stack_chk_guard" ascii
        $s5 = "___chkstk_darwin" ascii
        $s6 = "___stack_chk_fail" ascii
        $s7 = "/tmp/log_de.log" ascii
        $s8 = "_gethostbyname" ascii
        $s9 = "/tmp/.X1-unix" ascii
        $s10 = "[kworker/0:2]" ascii
        $s11 = "/usr/lib/dyld" ascii
    condition:
        filesize < 1048576 and 12 of them
}
