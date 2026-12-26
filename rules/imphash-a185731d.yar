rule Sightlines_imphash_a185731d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-a185731d"
        date = "2026-12-25"
        campaign = "imphash-a185731d"
        family = ""
        hash = "715997b07cd21e38a13883c88114e49a912f85b5311e223069178bfd4c19feff"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-a185731d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "CredUIPromptForWindowsCredentialsWorker" ascii
        $s1 = "CredUIPromptForWindowsCredentialsA" ascii
        $s2 = "CredUICmdLinePromptForCredentialsA" ascii
        $s3 = "CredUICmdLinePromptForCredentialsW" ascii
        $s4 = "CredUnPackAuthenticationBufferW" ascii
        $s5 = "CredUnPackAuthenticationBufferA" ascii
        $s6 = "CredPackAuthenticationBufferW" ascii
        $s7 = "CredPackAuthenticationBufferA" ascii
        $s8 = "CredUIPromptForCredentialsA" ascii
        $s9 = "CredUIPromptForCredentialsW" ascii
        $s10 = "SspiUnmarshalCredUIContext" ascii
        $s11 = "SspiPromptForCredentialsA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
