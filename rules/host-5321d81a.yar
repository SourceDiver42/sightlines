rule Sightlines_host_5321d81a_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-5321d81a"
        date = "2026-12-06"
        campaign = "host-5321d81a"
        family = "coinminer"
        hash = "6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-5321d81a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Cache/Dataset not set" ascii
        $s1 = "L3c L3k(L3s0L3{8H" ascii
        $s2 = "L3a L3i(L3q0L3y8H" ascii
        $s3 = "mov rax,i64" ascii
        $s4 = "SUWVATAUAVAWH" ascii
        $s5 = "config.json" ascii
        $s6 = "lea r,r+r*s" ascii
        $s7 = "testjz r,i" ascii
        $s8 = "xor rcx,rcx" ascii
        $s9 = "IMUL_RCP" ascii
        $s10 = "ISMULH_R" ascii
        $s11 = "imul r,r" ascii
    condition:
        filesize < 11298608 and 12 of them
}
