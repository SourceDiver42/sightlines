rule Sightlines_tlsh_af61a5b7_strrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-af61a5b7"
        date = "2026-12-10"
        campaign = "tlsh-af61a5b7"
        family = "strrat"
        hash = "35307f83b2437917f65638f0a13b0b7ef5334361687998a51004aa036ed475e7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-af61a5b7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "kingDavid/resources/PK" ascii
        $s1 = "kingDavid/PK" ascii
        $s2 = "META-INF/PK" ascii
        $s3 = "\"VO0Bo`m$" ascii
        $s4 = "];X#HziGB" ascii
        $s5 = "yXn50[*8d" ascii
        $s6 = "ERS7f~crcc" ascii
        $s7 = "1nglaleL2" ascii
        $s8 = "j8HCz$K8T" ascii
        $s9 = "*rvVA 7d" ascii
        $s10 = "1'Lf,)hi" ascii
        $s11 = "<rZdeGi{" ascii
    condition:
        filesize < 1048576 and 12 of them
}
