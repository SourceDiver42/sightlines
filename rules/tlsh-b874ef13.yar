rule Sightlines_tlsh_b874ef13_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b874ef13"
        date = "2026-11-29"
        campaign = "tlsh-b874ef13"
        family = ""
        hash = "2e5883a09cfc4391cb81db3f0da4d9b8cda21fc1b287e73a1624ad518d941b94"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b874ef13.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "p3f9J;]R^RI5F3g9H5_D%11F>L!9yMGE~8u./7gR~Oc6JKe" ascii
        $s1 = "pM}F%455,P-P;N=MhA/Pv;sF'.2P>1_8^8f0KOJO3:!01" ascii
        $s2 = "\"=yUzU\\<,?tFT?xH\"GI6{Uo5|U~6OF02S;}U\"V!V}6~U8E{~0B1" ascii
        $s3 = "vm%n)F`Csm~DSEtmxm`?gGLDB@wm.B$Bum)0\"OzmX|aB5=J?|m{my" ascii
        $s4 = "sNi==HLJgQxMhQiQ~EjQ)@~:t7kQI;o9fDmQ'B^.o:nQoQ0AlQqQ9" ascii
        $s5 = "34?J/GtVuV|~,944vV88DM)Mv4xV#D-91>_H2>x=lDyJ9E.9\\IyV#" ascii
        $s6 = "M.~=4Q%MYLN.6Q5Q8Q7Q9Q:Qt058;7<={C$6h@w8O.n9<QHLFEy;;Q=QQ.R.^Eu3&" ascii
        $s7 = "OI_2NHElS4U@DlIlyCcLGlHl.5JlcG_BqH=EFlGKl2Ll(OBDEOq;Kl1B\\l(AxFPI-" ascii
        $s8 = "LIX:eHCHMEANOZP<*uPZ60T6M@`IQZB;GC[;7?j" ascii
        $s9 = "Gk%|l;S1&|NkX7n;m;MOMkLk'AM5CO:3\\>'|(|KkPkQkOkX8@Mo;'G^" ascii
        $s10 = "i@AR@R#>a8CR>HDR\\H4BnB(6nF1CnGNKFRj@o.p.57T" ascii
        $s11 = "@HWRC1QA}8E8g6[R!C~B+6$>\\RZRD2fB8<K;&1b" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2293648 and 12 of them
}
