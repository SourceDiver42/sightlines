rule Sightlines_tlsh_862e5e25_vidar
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-862e5e25"
        date = "2026-11-25"
        campaign = "tlsh-862e5e25"
        family = "vidar"
        hash = "8da8e118f9b760f33418dba61c2090d292f3d521a0c35e12ca5dec6e4f616339"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-862e5e25.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "38C142DC0F3}N531EE4F2-1C92" ascii
        $s1 = " jowa roapiz zo(Yet8 guco" ascii
        $s2 = "rtparn templaeWboker>requ" ascii
        $s3 = "_yux-zibimpu@ki-cf" ascii
        $s4 = ">x2Rr[=cA.pwjHmi" ascii
        $s5 = "^ed4f,umeptc^97w" ascii
        $s6 = "Nminf0bjriCse" ascii
        $s7 = "wClCdCx(M7 KA" ascii
        $s8 = "Vu4=LQn_Rp! " ascii
        $s9 = "}prof$Vd\\v_h" ascii
        $s10 = "mf{XfPf]p{>'G" ascii
        $s11 = "'.8mnem-frpB" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
