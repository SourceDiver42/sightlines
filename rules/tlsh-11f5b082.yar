rule Sightlines_tlsh_11f5b082_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-11f5b082"
        date = "2026-12-07"
        campaign = "tlsh-11f5b082"
        family = ""
        hash = "0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-11f5b082.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$Id: UPX 4.24 Copyright (C) 1996-2024 the UPX Team. All Rights Reserved. $" ascii
        $s1 = "$Info: This file is packed with the UPX executable packer http://upx.sf.net $" ascii
        $s2 = " !rrrr\"#$%rrrr&'()rrrr*+,-rrrr./01rrrr2345rrrr6789rrrr:;<=rrrr>?@ArrrrBCDErrrrFGHIrrrrJKLMrrrrNOPQrr" ascii
        $s3 = " !9999\"#$%9999&'()9999*+,-9999./0199992345999967899999;<=>9999@ABC9999DFJK9999LMNO9999PRST9999UVWX99" ascii
        $s4 = " rrrr!\"#$rrrr%&'(rrrr)*+,rrrr-./0rrrr1234rrrr5678rrrr9:;<rrrr=>?@rrrrABCDrrrrEFGHrrrrIJKLrrrrMNOPrrr" ascii
        $s5 = "rQRSTrrrrVWXYrrrrZ[\\]rrrr^_`arrrrbcderrrrfghirrrrjklmrrrrnopqrrrrrsturrrrvwxyrrrrz{|}rrrr~" ascii
        $s6 = "99YZ[\\9999]^_`9999abcd9999efgh9999ijkl9999mnop9999qrst9999uvwx9999yz{|9999}~" ascii
        $s7 = " !#rrrr$`abrrrrcdefrrrrghijrrrrklmnrrrropqrrrrrstuvrrrrwxyzrrrr{|}~rrrr" ascii
        $s8 = " \"rrrr$%&/rrrr5679rrrr:<DGrrrrHI_`rrrrabc" ascii
        $s9 = "PROT_EXEC|PROT_WRITE failed." ascii
        $s10 = "]Rqg{x[snE#Ai=Hv$GJ" ascii
        $s11 = "_X3.4-1968//TR\"LIT/" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 17629136 and 11 of them
}
