rule Sightlines_tlsh_90113b04_vshell
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-90113b04"
        date = "2026-12-03"
        campaign = "tlsh-90113b04"
        family = "vshell"
        hash = "06f5f087a72911203d55988a3ebfdbecffbb3827071a515feaa1646a2417411b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-90113b04.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " !9999\"#$%9999&'()9999*+,-9999./0199992345999967899999:;<=9999>?@A9999BCDE9999FGHI9999JKLM9999NOPQ99" ascii
        $s1 = "99RSTU9999VWXY9999Z[\\]9999^_`a9999bcde9999fghi9999jklm9999nopq9999rstu9999vwxy9999z{|}9999~" ascii
        $s2 = "lLmLoLtLuMcMeMnNdNlNoPcPdPePfPiP" ascii
        $s3 = "l9IGg0ywbgC1oq8Nr79m1" ascii
        $s4 = "`dX\\Hndfd^dVdNdFd>d6d.d&d" ascii
        $s5 = "JMFHjWzdpKDv\\yxAk" ascii
        $s6 = "w5RYeTSnJVZX3IdPm" ascii
        $s7 = ".GMqYXQQIkAH1N25h" ascii
        $s8 = "X51rI9iFfXP_p8jae" ascii
        $s9 = "ZW3BUCwRoXkUpzR0h" ascii
        $s10 = "mt2P1CdEEqqUsyxz7" ascii
        $s11 = "g7PW3y>GkkcQOjV2" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8269824 and 12 of them
}
