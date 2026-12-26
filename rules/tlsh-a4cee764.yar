rule Sightlines_tlsh_a4cee764_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a4cee764"
        date = "2026-12-04"
        campaign = "tlsh-a4cee764"
        family = ""
        hash = "724bf135d0c0fdeefcbc01e8a38bc74e8532bf87a5dbbd67e57faeb666d9aa9a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a4cee764.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "8!:#A$D&F(H)L+M.N/O0P1Q2T3U6Z7[;\\<_=`>b?d@iAmBnCoDrEvGwHyI~L" wide
        $s1 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__UnknownNodeObje" ascii
        $s2 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__UnknownNodeNull" ascii
        $s3 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__ParamsReadRegex" ascii
        $s4 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__EnsureArrayInde" ascii
        $s5 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__Utilities" ascii
        $s6 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__EncodeCharRegex" ascii
        $s7 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s8 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__DecodeCharRegex" ascii
        $s9 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s10 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s11 = "<RegexGenerator_g>FE43276E91F33A3AA3B9BA95E17FDC72A1AE815A498391FC2B0719A792911DEF2__LanguageRegex_2" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 15576736 and 12 of them
}
