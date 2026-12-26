rule Sightlines_host_8cfa1eef_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-8cfa1eef"
        date = "2026-11-06"
        campaign = "host-8cfa1eef"
        family = ""
        hash = "4476a579c8684e9297b69123bde982560413c4643b411a4da2c6929fc7785e4c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-8cfa1eef.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/usr/lib/libSystem.B.dylib" ascii
        $s1 = "_realpath$DARWIN_EXTSN" ascii
        $s2 = "__mh_execute_header" ascii
        $s3 = "___stack_chk_guard" ascii
        $s4 = "___stack_chk_fail" ascii
        $s5 = "/tmp/log_de.log" ascii
        $s6 = "_gethostbyname" ascii
        $s7 = "/tmp/.X1-unix" ascii
        $s8 = "[kworker/0:2]" ascii
        $s9 = "/usr/lib/dyld" ascii
        $s10 = "__unwind_info" ascii
        $s11 = "__DATA_CONST" ascii
    condition:
        filesize < 1048576 and 12 of them
}
