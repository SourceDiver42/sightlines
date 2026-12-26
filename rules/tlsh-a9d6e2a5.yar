rule Sightlines_tlsh_a9d6e2a5_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a9d6e2a5"
        date = "2026-12-07"
        campaign = "tlsh-a9d6e2a5"
        family = ""
        hash = "2af88eabadc48f7acd23701f05a0d18d2ea52dc1b9d3394767a3cbbe234ae201"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a9d6e2a5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "6*func(lzaGOtdg.Fpnsv_c0L) (*q04BMcK.OYZIHwXx1i, error)" ascii
        $s1 = "]string; oDrjXk4_25p.cNdHjxYM65na int; oDrjXk4_25p.av8rzudA16Q gvYJS_j5dHF.R6oOvzMPzbZ; oDrjXk4_25p." ascii
        $s2 = "J*func(h4RWg8.Lrav3Hp_nH8, string, string) ([]oDrjXk4_25p.ExhqifBTw, error)" ascii
        $s3 = "9*func(uint8) Mse7BAaCT5.decFunc[*EwA4goaN18.FZFpI1Eh_Vnr]" ascii
        $s4 = "@*struct { sync.MO2Q1E9x5PVz; v3vAOAaH0G4 *imqkjkza.Certificate }" ascii
        $s5 = "*struct { F uintptr; X0 *oDrjXk4_25p.AlKOUyU; X1 h4RWg8.Lrav3Hp_nH8; X2 *oDrjXk4_25p.ifd1m_x41h4; X3" ascii
        $s6 = "type:.eq.struct { sync.MO2Q1E9x5PVz; imqkjkza.v3vAOAaH0G4 *imqkjkza.Certificate }" ascii
        $s7 = "g*struct { F uintptr; X0 *struct { sync.MO2Q1E9x5PVz; v3vAOAaH0G4 *imqkjkza.Certificate }; X1 *[]uin" ascii
        $s8 = "q*func(h4RWg8.Lrav3Hp_nH8, string, *oDrjXk4_25p.Czqxk5aj, *oDrjXk4_25p.Czqxk5aj) (*oDrjXk4_25p.V0XYc" ascii
        $s9 = "A*func(*q04BMcK.OYZIHwXx1i, *q04BMcK.Ea210cdrkIc) ([]uint8, error)" ascii
        $s10 = "9*func(uint8) Mse7BAaCT5.decFunc[*EwA4goaN18.IoB1tMaoNSHZ]" ascii
        $s11 = "iyXQBtvEw int; oDrjXk4_25p.oQ1wSz9aF bool; oDrjXk4_25p.r48Hk9UK5eo bool; oDrjXk4_25p.jEP0WN5 []strin" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 16392462 and 12 of them
}
